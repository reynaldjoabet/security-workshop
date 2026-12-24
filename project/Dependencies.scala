import sbt.*

object Dependencies {

  private object Versions {

    val munit        = "1.3.7"
    val bouncycastle = "1.87"
    val password4j   = "1.8.4"
    val auth0        = "4.6.2"
    val nimbusJwt    = "10.11.1"
    val nimbusOidc   = "11.39.1"
    val hedgehog     = "0.16.0"
    val pureconfig   = "0.17.12"
    val flyway       = "13.15.0"
    val tink         = "1.24.0"
    val awsV2        = "2.61.7"
    val postgresql   = "42.7.15"

    val testcontainers = "2.0.5"

  }
  lazy val munit      = "org.scalameta" %% "munit"      % Versions.munit
  lazy val auth0      = "com.auth0"      % "java-jwt"   % Versions.auth0
  lazy val password4j = "com.password4j" % "password4j" % Versions.password4j

  lazy val bouncycastle =
    "org.bouncycastle" % "bcpkix-jdk18on" % Versions.bouncycastle

  lazy val bouncycastleProvider =
    "org.bouncycastle" % "bcprov-jdk18on" % Versions.bouncycastle

  lazy val nimbusdsJoseJwt =
    "com.nimbusds" % "nimbus-jose-jwt" % Versions.nimbusJwt

  lazy val nimbusdsOauth2OidcSdk =
    "com.nimbusds" % "oauth2-oidc-sdk" % Versions.nimbusOidc

  // Nimbus loads it at run time for Ed25519, X25519 and XChaCha20
  lazy val tink = "com.google.crypto.tink" % "tink" % Versions.tink % Runtime

  lazy val hedgehogSbt =
    "qa.hedgehog" %% "hedgehog-sbt" % Versions.hedgehog % Test

  // https://hedgehog.qa/
  lazy val hedgehogCore =
    "qa.hedgehog" %% "hedgehog-core" % Versions.hedgehog % Test

  lazy val pureconfig =
    "com.github.pureconfig" %% "pureconfig-core" % Versions.pureconfig

  lazy val pureconfigGeneric =
    "com.github.pureconfig" %% "pureconfig-generic-scala3" % Versions.pureconfig

  lazy val flyway = "org.flywaydb"           % "flyway-core" % Versions.flyway
  lazy val rds    = "software.amazon.awssdk" % "rds"         % Versions.awsV2

  // Flyway finds both at run time: its PostgreSQL support is a module of its own
  lazy val flywayPostgresql =
    "org.flywaydb" % "flyway-database-postgresql" % Versions.flyway % Runtime

  lazy val postgresql = "org.postgresql" % "postgresql" % Versions.postgresql

  lazy val testcontainersPostgresql =
    "org.testcontainers" % "testcontainers-postgresql" % Versions.testcontainers % Test

}
