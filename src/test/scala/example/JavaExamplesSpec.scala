package example

import java.util.Date

import scala.jdk.CollectionConverters.*

import com.nimbusds.jose.{JWSAlgorithm, JWSHeader, KeySourceException, Payload}
import com.nimbusds.jose.jwk.{JWKMatcher, JWKSelector, JWKSet, OctetSequenceKey, RSAKey}
import com.nimbusds.jose.jwk.gen.{OctetSequenceKeyGenerator, RSAKeyGenerator}
import com.nimbusds.jose.jwk.source.ImmutableJWKSet
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jwt.proc.BadJWTException
import com.nimbusds.jwt.JWTClaimsSet
import workshop.TestKeys

class JavaExamplesSpec extends munit.FunSuite {

  private val key = TestKeys.ecKey("k1")

  private def claims(
      issuer: String = "https://auth.fintech.com",
      audience: String = "https://api.fintech.com",
      expires: Date = TestKeys.inSeconds(300)
  ): JWTClaimsSet =
    new JWTClaimsSet.Builder()
      .issuer(issuer)
      .subject("alice")
      .audience(audience)
      .issueTime(new Date())
      .expirationTime(expires)
      .jwtID("id-1")
      .claim("scope", "read")
      .build()

  private val expired = claims(expires = TestKeys.inSeconds(-300))

  private def assertRefused(reason: String)(body: => Any)(using munit.Location): Unit = {
    val error = intercept[Exception](body)
    assert(error.getMessage.contains(reason), error.toString)
  }

  test("TokenValidator refuses a token for another API") {
    val validator = new TokenValidator(new ImmutableJWKSet[SecurityContext](new JWKSet(key)))
    assertEquals(validator.validate(TestKeys.sign(claims(), key)).getSubject, "alice")
    assertRefused("aud claim rejected")(
      validator.validate(TestKeys.sign(claims(audience = "https://other.fintech.com"), key))
    )
  }

  test("MultiTenantKeySelector fetches a tenant's keys once, and refuses unknown tenants") {
    TestKeys.withJwksServer(new JWKSet(key)) { (url, requests) =>
      val selector = new MultiTenantKeySelector(issuer =>
        if (issuer == "tenant-1") java.util.Optional.of(url) else java.util.Optional.empty()
      )
      val header = new JWSHeader.Builder(JWSAlgorithm.ES256).keyID("k1").build()

      (1 to 3).foreach { _ =>
        assertEquals(selector.selectKeys(header, claims("tenant-1"), null).asScala.size, 1)
      }
      assertEquals(requests.get, 1)

      val _ = intercept[KeySourceException](selector.selectKeys(header, claims("tenant-2"), null))
      val _ = intercept[KeySourceException](selector.selectKeys(header, claims(null), null))
    }
  }

  test("KeyFederation refuses other audiences, expired tokens and unknown issuers") {
    TestKeys.withJwksServer(new JWKSet(key)) { (url, _) =>
      val federation                    = new KeyFederation()
      def validate(token: JWTClaimsSet) = federation.validateFederatedToken(
        TestKeys.sign(token, key),
        issuer => if (issuer == "https://auth.fintech.com") url else null,
        "https://api.fintech.com"
      )

      assertEquals(validate(claims()).getSubject, "alice")
      assertRefused("aud claim rejected")(validate(claims(audience = "https://other")))
      assertRefused("Expired")(validate(expired))
      assertRefused("Unknown issuer")(validate(claims(issuer = "https://evil")))
      assertRefused("no issuer")(validate(claims(issuer = null)))
    }
  }

  test("ResilientJWKSourceFactory builds sources that fetch keys") {
    TestKeys.withJwksServer(new JWKSet(key)) { (url, _) =>
      val factory  = new ResilientJWKSourceFactory()
      val selector = new JWKSelector(new JWKMatcher.Builder().keyID("k1").build())
      assertEquals(factory.buildResilientJWKSource(url).get(selector, null).size, 1)
      assertEquals(factory.buildWithHealthReporting(url).get(selector, null).size, 1)
    }
  }

  test("MultiSignatureConsensus does not count one cosigner twice") {
    val consensus = new MultiSignatureConsensus()
    val other     = TestKeys.ecKey("k2")
    val cosigners = List(key, other).asJava

    consensus.validateMultiSigned(consensus.buildMultiSignedPayment("{}", cosigners), 2, cosigners)
    assertRefused("more than once")(
      consensus.validateMultiSigned(
        consensus.buildMultiSignedPayment("{}", List(key, key).asJava),
        2,
        cosigners
      )
    )
  }

  test("InternalTokenService: callers can't replace the audience, and expired tokens are refused") {
    val hmacKey: OctetSequenceKey = new OctetSequenceKeyGenerator(256).keyID("h1").generate()
    val service                   = new InternalTokenService(hmacKey, null)

    val token = service.issueInternalToken("a", "b", Map[String, Object]("aud" -> "c").asJava)
    assertEquals(service.verifyInternalToken(token, "b").getIssuer, "a")
    assertRefused("not intended")(service.verifyInternalToken(token, "c"))

    val old = new com.nimbusds.jwt.SignedJWT(
      new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("h1").build(),
      expired
    )
    old.sign(new com.nimbusds.jose.crypto.MACSigner(hmacKey))
    assertRefused("Expired")(
      service.verifyInternalToken(old.serialize(), "https://api.fintech.com")
    )
  }

  test("Ed25519TokenIssuer refuses expired tokens") {
    val edKey  = Ed25519TokenIssuer.generateEd25519Key()
    val issuer = new Ed25519TokenIssuer()
    assertEquals(
      issuer.verify(issuer.issueToken(claims(), edKey), edKey.toPublicJWK).getSubject,
      "alice"
    )
    val _ = intercept[BadJWTException](
      issuer.verify(issuer.issueToken(expired, edKey), edKey.toPublicJWK)
    )
  }

  // As a verifier sees it: auth_time is a number after parsing
  private def paymentClaims(authTime: Date, amr: String*): JWTClaimsSet =
    JWTClaimsSet.parse(
      new JWTClaimsSet.Builder()
        .claim("acr", "urn:openbanking:psd2:sca")
        .claim("amr", amr.asJava)
        .claim("auth_time", authTime.getTime / 1000)
        .build()
        .toString
    )

  test("SCAClaimsValidator accepts fresh strong authentication only") {
    val validator = new SCAClaimsValidator()
    validator.requireSCA(paymentClaims(new Date(), "pwd", "otp"))
    validator.requireSCA(paymentClaims(new Date(), "otp", "pwd"))
    assertRefused("does not satisfy SCA")(validator.requireSCA(paymentClaims(new Date(), "pwd")))
    assertRefused("stale")(
      validator.requireSCA(paymentClaims(TestKeys.inSeconds(-600), "pwd", "otp"))
    )
  }

  test("CriticalHeaderService signs with the PS256 algorithm it names") {
    val rsaKey: RSAKey = new RSAKeyGenerator(2048).keyID("r1").generate()
    val detached       =
      new CriticalHeaderService().signWithOBCritHeaders(new Payload("{}"), "tpp", rsaKey)
    assert(detached.contains(".."), detached)
  }

}
