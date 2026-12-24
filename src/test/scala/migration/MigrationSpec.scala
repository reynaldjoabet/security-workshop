package migration

import java.sql.{Connection, DriverManager}
import java.util.UUID

import scala.concurrent.duration.*
import scala.util.Using

import org.flywaydb.core.api.FlywayException
import org.testcontainers.postgresql.PostgreSQLContainer
import org.testcontainers.utility.DockerImageName

class MigrationSpec extends munit.FunSuite {

  override val munitTimeout: Duration = 2.minutes

  private lazy val postgres = new PostgreSQLContainer(
    DockerImageName
      .parse(
        "postgres:19.0-alpine@sha256:6b82e2d3451fb17269ec8993e3aaad8e02f8d729c8c207a0a3cb83a3e938b6b8"
      )
      .asCompatibleSubstituteFor("postgres")
  ).withPassword(UUID.randomUUID().toString) // Docker opens the port to the local network

  override def beforeAll(): Unit = postgres.start()
  override def afterAll(): Unit  = postgres.stop()

  private def connect(): Connection =
    DriverManager.getConnection(postgres.getJdbcUrl, postgres.getUsername, postgres.getPassword)

  private def execute(connection: Connection, sql: String): Unit =
    Using.resource(connection.createStatement()) { statement =>
      val _ = statement.execute(sql)
    }

  test("a migration gives up on a locked table, and succeeds once the lock is gone") {
    val flyway = Main.flyway(
      postgres.getJdbcUrl,
      postgres.getUsername,
      postgres.getPassword,
      "classpath:db/locktest"
    )

    Using.resource(connect()) { other =>
      // Not in public, where Flyway accepts no tables it didn't create
      execute(other, "CREATE SCHEMA app CREATE TABLE account (id int PRIMARY KEY)")
      other.setAutoCommit(false)
      execute(other, "LOCK TABLE app.account IN ACCESS SHARE MODE") // what a long SELECT holds

      val error = intercept[FlywayException](flyway.migrate())
      assert(error.getMessage.contains("lock timeout"), error.getMessage)

      other.rollback()
    }

    assertEquals(flyway.migrate().migrationsExecuted, 1)
  }

}
