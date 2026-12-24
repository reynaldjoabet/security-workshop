package workshop

import java.net.URI
import java.util.Date

import scala.util.{Failure, Try}

import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import com.nimbusds.oauth2.sdk.dpop.verifiers.{DPoPProofUse, InMemoryDPoPSingleUseChecker}
import com.nimbusds.oauth2.sdk.dpop.DefaultDPoPProofFactory
import com.nimbusds.oauth2.sdk.id.JWTID
import com.nimbusds.oauth2.sdk.token.DPoPAccessToken
import com.nimbusds.oauth2.sdk.util.singleuse.SingleUseChecker

class DPoPManagerSpec extends munit.FunSuite {

  private val url             = "https://api.example.com/payments"
  private val clientKey       = TestKeys.ecKey("client")
  private given issuer: ECKey = TestKeys.ecKey("issuer")

  private val checker = new InMemoryDPoPSingleUseChecker(120, 600)

  private given usedProofs: SingleUseChecker[DPoPProofUse] = checker

  override def afterAll(): Unit = checker.shutdown()

  private def newToken(): SignedJWT =
    SignedJWT.parse(DPoPManager.issueDPoPBoundToken("alice", clientKey.toPublicJWK).get)

  private val token = newToken()

  private def proof(
      key: ECKey = clientKey,
      method: String = "POST",
      forToken: SignedJWT = token,
      issuedAt: Date = new Date()
  ): String =
    new DefaultDPoPProofFactory(key, JWSAlgorithm.ES256)
      .createDPoPJWT(
        new JWTID(),
        method,
        URI.create(url),
        issuedAt,
        new DPoPAccessToken(forToken.serialize()),
        null
      )
      .serialize()

  private def verify(proof: String, accessToken: SignedJWT = token): Try[Unit] =
    DPoPManager.verifyDPoPProof(proof, accessToken, "POST", url)

  private def assertRefused(result: Try[Unit], reason: String)(using munit.Location): Unit =
    result match {
      case Failure(error) =>
        assert(Option(error.getMessage).exists(_.contains(reason)), error.toString)
      case _ => fail("accepted")
    }

  test("accepts a valid proof") {
    verify(proof()).get
  }

  test("refuses a proof used twice") {
    val once = proof()
    verify(once).get
    assertRefused(verify(once), "jti")
  }

  test("refuses a proof for another method") {
    assertRefused(verify(proof(method = "GET")), "htm")
  }

  test("refuses a proof made for another access token") {
    assertRefused(verify(proof(forToken = newToken())), "ath")
  }

  test("refuses an old proof") {
    assertRefused(verify(proof(issuedAt = TestKeys.inSeconds(-600))), "iat")
  }

  test("refuses a proof made with another key") {
    assertRefused(verify(proof(key = TestKeys.ecKey("thief"))), "JWK doesn't match")
  }

  test("refuses an access token that is not bound to a key") {
    val unbound = SignedJWT.parse(
      TestKeys.sign(new JWTClaimsSet.Builder().subject("alice").build(), issuer)
    )
    assertRefused(verify(proof(forToken = unbound), unbound), "not bound")
  }

}
