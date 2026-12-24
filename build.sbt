import Dependencies._

ThisBuild / scalaVersion := "3.10.0"
ThisBuild / version      := "0.1.0-SNAPSHOT"

ThisBuild / crossScalaVersions := Seq("3.9.0")

ThisBuild / scalacOptions := Seq(
  "-encoding",
  "UTF-8",
  "-no-indent",
  "-deprecation",
  "-feature",
  "-unchecked",
  // "-Werror",
  // "-Wunused:all",
  "-Wvalue-discard",
  "-Wnonunit-statement",
  "-language:strictEquality",
  "-Xcheck-macros",
  "-Xmax-inlines:64"
)

Global / onChangedBuildSource := ReloadOnSourceChanges

// ── Caching ───────────────────────────────────────────────────────────────────
// All tasks are cached by default in sbt 2.x (local machine-wide disk cache).
// To add a Bazel-compatible remote cache backend, add `addRemoteCachePlugin`
// to project/plugins.sbt and set:
//   Global / remoteCache := Some(uri("grpc://your-cache-host:2024"))
// For tasks with non-serializable result types, opt out with Def.uncached:
//   myTask := Def.uncached { ... }

// ── Root project ──────────────────────────────────────────────────────────────
lazy val root = rootProject
  .settings(
    name                 := "security-workshop",
    libraryDependencies ++= Seq(
      munit % Test,
      bouncycastle,
      bouncycastleProvider,
      password4j,
      auth0,
      nimbusdsJoseJwt,
      nimbusdsOauth2OidcSdk,
      tink,
      hedgehogSbt,
      hedgehogCore,
      pureconfig,
      pureconfigGeneric,
      flyway,
      flywayPostgresql,
      postgresql % Runtime,
      testcontainersPostgresql,
      rds
    ),
    // Testcontainers removes its containers when the test JVM ends
    Test / fork := true
    // exportJars defaults to true in sbt 2.x; set false if getResource("/") breaks
    // exportJars := false,
  )
