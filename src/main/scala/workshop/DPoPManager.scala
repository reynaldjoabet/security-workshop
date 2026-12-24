package workshop

import java.net.URI
import java.time.Instant
import java.util.{Date, UUID}

import scala.jdk.CollectionConverters.*
import scala.util.Try

import com.nimbusds.jose.{Option as _, *}
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.{ECKey, JWK}
import com.nimbusds.jwt.*
import com.nimbusds.oauth2.sdk.dpop.verifiers.{
  DPoPIssuer,
  DPoPProofUse,
  DPoPProtectedResourceRequestVerifier
}
import com.nimbusds.oauth2.sdk.dpop.JWKThumbprintConfirmation
import com.nimbusds.oauth2.sdk.token.DPoPAccessToken
import com.nimbusds.oauth2.sdk.util.singleuse.SingleUseChecker
import com.nimbusds.openid.connect.sdk.Nonce

object DPoPManager {

  private val MaxClockSkewSeconds = 30L
  private val MaxProofAgeSeconds  = 60L

  // 1. Issuing: Bind the access token to the client's public JWK thumbprint
  def issueDPoPBoundToken(subject: String, clientJwk: JWK)(using
      signingKey: ECKey
  ): Try[String] = Try {
    // Calculate the SHA-256 thumbprint of the client's JWK
    val jktThumbprint = clientJwk.computeThumbprint().toString
    val now           = Instant.now()

    val claims = new JWTClaimsSet.Builder()
      .subject(subject)
      .issueTime(Date.from(now))
      .expirationTime(Date.from(now.plusSeconds(300)))
      .jwtID(UUID.randomUUID().toString)
      // Standard DPoP confirmation claim component
      .claim("cnf", Map("jkt" -> jktThumbprint).asJava)
      .build()

    // ... sign as usual
    val jwt = new SignedJWT(
      new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(signingKey.getKeyID).build(),
      claims
    )
    jwt.sign(new ECDSASigner(signingKey))
    jwt.serialize()
  }

  /**
    *   2. Verifying: Ensure the API request is accompanied by a valid DPoP Proof JWT, with the
    *      checks of RFC 9449 section 4.3: header type, signature, method, URL, age, the access
    *      token's hash (`ath`) and key (`cnf.jkt`), and that the proof is used once.
    *
    * @param accessToken
    *   the access token, whose own signature and claims the caller has already verified
    * @param usedProofs
    *   remembers the proofs already seen. All servers of one API must share it: Nimbus's
    *   `InMemoryDPoPSingleUseChecker` is enough for a single server only
    */
  def verifyDPoPProof(
      dpopProofToken: String,
      accessToken: SignedJWT,
      httpMethod: String,
      httpUrl: String
  )(using usedProofs: SingleUseChecker[DPoPProofUse]): Try[Unit] = Try {
    val boundKey = Option(JWKThumbprintConfirmation.parse(accessToken.getJWTClaimsSet))
      .getOrElse(throw new IllegalArgumentException("Access token is not bound to a DPoP key"))

    val verifier = new DPoPProtectedResourceRequestVerifier(
      Set(JWSAlgorithm.ES256).asJava,
      MaxClockSkewSeconds,
      MaxProofAgeSeconds,
      usedProofs
    )
    val noNonce: Nonce = null // this server gives its clients no nonce
    verifier.verify(
      httpMethod,
      URI.create(httpUrl),
      // Proof ids are unique per key, so the key's thumbprint is what they are counted under
      new DPoPIssuer(boundKey.getValue.toString),
      SignedJWT.parse(dpopProofToken),
      new DPoPAccessToken(accessToken.getParsedString),
      boundKey,
      noNonce
    )
  }

}
