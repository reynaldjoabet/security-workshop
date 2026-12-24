package workshop

import scala.jdk.CollectionConverters.*

import com.nimbusds.jose.{JWSAlgorithm, JWSHeader, KeySourceException}
import com.nimbusds.jose.jwk.{ECKey, JWKSet}
import com.nimbusds.jose.jwk.source.{ImmutableJWKSet, JWKSource}
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jwt.JWTClaimsSet

class TokenChecksSpec extends munit.FunSuite {

  private given key: ECKey = TestKeys.ecKey("k1")

  private given keySource: JWKSource[SecurityContext] = new ImmutableJWKSet(new JWKSet(key))

  // ── TokenValidator ──────────────────────────────────────────────────────────
  private val validator = new TokenValidator(keySource)

  private def accessToken(audience: String): String = TestKeys.sign(
    new JWTClaimsSet.Builder()
      .issuer("https://auth.fintech.com")
      .subject("alice")
      .audience(audience)
      .expirationTime(TestKeys.inSeconds(300))
      .build(),
    key
  )

  test("TokenValidator accepts what TokenIssuer issues") {
    val token = TokenIssuer.issueAccessToken("alice", List("read", "write")).get
    assertEquals(validator.validate(token).map(_.getScopeList), Right(List("read", "write")))
  }

  test("TokenValidator refuses a token for another API") {
    assert(validator.validate(accessToken("https://api.fintech.com")).isRight)
    val refused = validator.validate(accessToken("https://other.fintech.com"))
    assert(refused.left.exists(_.getMessage.contains("aud claim rejected")), refused.toString)
  }

  // ── JARMValidator ───────────────────────────────────────────────────────────
  private def jarm(change: JWTClaimsSet.Builder => JWTClaimsSet.Builder): Either[String, String] = {
    val valid = new JWTClaimsSet.Builder()
      .issuer("https://as.example.com")
      .audience("client-1")
      .expirationTime(TestKeys.inSeconds(300))
      .claim("state", "s1")
      .claim("code", "c1")
    JARMValidator.validateAuthorizationResponse(
      TestKeys.sign(change(valid).build(), key),
      "s1",
      "https://as.example.com",
      "client-1"
    )
  }

  private def assertRefused(result: Either[String, String], reason: String)(using
      munit.Location
  ): Unit =
    assert(result.left.exists(_.contains(reason)), result.toString)

  test("JARM returns the code of a valid response") {
    assertEquals(jarm(identity), Right("c1"))
  }

  test("JARM refuses another client's response") {
    assertRefused(jarm(_.audience("client-2")), "aud")
  }

  test("JARM refuses another issuer") {
    assertRefused(jarm(_.issuer("https://evil.example.com")), "iss")
  }

  test("JARM refuses a response without exp") {
    assertRefused(jarm(_.expirationTime(null)), "exp")
  }

  test("JARM refuses an expired response") {
    assertRefused(jarm(_.expirationTime(TestKeys.inSeconds(-300))), "Expired")
  }

  test("JARM refuses another state") {
    assertRefused(jarm(_.claim("state", "s2")), "State mismatch")
  }

  // ── MultiTenantKeySelector ──────────────────────────────────────────────────
  private val header = new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("k1").build()

  private def claimsFrom(issuer: String): JWTClaimsSet =
    new JWTClaimsSet.Builder().issuer(issuer).build()

  test("MultiTenantKeySelector fetches a tenant's keys once, and refuses unknown tenants") {
    TestKeys.withJwksServer(new JWKSet(key)) { (url, requests) =>
      val selector = new MultiTenantKeySelector(issuer => Option.when(issuer == "tenant-1")(url))

      (1 to 3).foreach { _ =>
        assertEquals(selector.selectKeys(header, claimsFrom("tenant-1"), null).asScala.size, 1)
      }
      assertEquals(requests.get, 1)

      val _ = intercept[KeySourceException](
        selector.selectKeys(header, claimsFrom("tenant-2"), null)
      )
    }
  }

  // ── Smaller ones ────────────────────────────────────────────────────────────
  test("at_hash with an unsupported algorithm is an error value, not an exception") {
    assertEquals(
      IdTokenBindingValidator.validateAtHash(claimsFrom("i"), "token", JWSAlgorithm.HS256),
      Left("Unsupported algorithm: HS256")
    )
  }

  test("payment amounts are never written in scientific notation") {
    val details =
      RichAuthorizationBuilder.buildPaymentAuthorizationDetails(BigDecimal("1E+3"), "EUR", "I", "N")
    assert(details("instructedAmount").toString.contains("amount=1000"), details.toString)
  }

}
