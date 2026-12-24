package migration

import java.net.URLEncoder
import java.nio.charset.StandardCharsets.UTF_8
import java.nio.file.Path

import scala.jdk.CollectionConverters.*

import org.flywaydb.core.api.output.MigrateResult
import org.flywaydb.core.Flyway
import pureconfig.*
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider
import software.amazon.awssdk.regions.Region
import software.amazon.awssdk.services.rds.model.GenerateAuthenticationTokenRequest
import software.amazon.awssdk.services.rds.RdsUtilities

/**
  * @param sslRootCert
  *   the AWS certificate bundle for the region, a file on disk because the PostgreSQL driver can't
  *   read it from inside a jar
  */
final case class MigrationConfig(
    host: String,
    port: Int,
    url: String,
    username: String,
    sslRootCert: Path
) derives ConfigReader

class Main {

  def runMigration(): MigrateResult = {
    val config = ConfigSource.default.load[MigrationConfig] match {
      case Left(value) =>
        throw new RuntimeException(
          s"Failed to load database migration config${value.prettyPrint()}"
        )
      case Right(value) => value
    }
    val rdsClient = RdsUtilities.builder().region(Region.EU_WEST_2).build()
    val request   = GenerateAuthenticationTokenRequest
      .builder()
      .credentialsProvider(DefaultCredentialsProvider.builder().build())
      .hostname(config.host)
      .port(config.port)
      .username(config.username)
      .region(Region.EU_WEST_2)
      .build()

    val password    = rdsClient.generateAuthenticationToken(request)
    val sslRootCert = URLEncoder.encode(config.sslRootCert.toString, UTF_8)
    val url         = s"${config.url}?ssl=true&sslrootcert=$sslRootCert&sslmode=verify-full"

    Main.flyway(url, config.username, password).migrate()
  }

}

object Main {

  /**
    * A migration gives up after waiting 5 seconds for a table lock. Without the limit, an `ALTER
    * TABLE` behind one long query makes every later query on that table wait too. A migration that
    * gives up has changed nothing and can be run again.
    */
  def flyway(
      url: String,
      username: String,
      password: String,
      location: String = "classpath:db/migration"
  ): Flyway =
    Flyway
      .configure()
      .dataSource(url, username, password)
      .locations(location)
      .jdbcProperties(Map("options" -> "-c lock_timeout=5s").asJava)
      .load()

}
