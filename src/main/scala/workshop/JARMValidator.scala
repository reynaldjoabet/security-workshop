package workshop

import scala.jdk.CollectionConverters.*
import scala.util.Try

import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.JWSVerificationKeySelector
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier
import com.nimbusds.jwt.proc.DefaultJWTProcessor
import com.nimbusds.jwt.JWTClaimsSet

object JARMValidator {

  /**
    * Checks the signature, `iss`, `aud` (our own client id) and `exp` as JARM requires, then
    * `state`, and returns the authorization code.
    */
  def validateAuthorizationResponse(
      jarmToken: String,
      expectedState: String,
      expectedIssuer: String,
      clientId: String
  )(using keySource: JWKSource[SecurityContext]): Either[String, String] =
    for {
      claims <- verifiedClaims(jarmToken, expectedIssuer, clientId)
      _      <- Either.cond(
             claims.getStringClaim("state") == expectedState,
             (),
             "State mismatch — CSRF suspected"
           )
      code <- Option(claims.getStringClaim("code"))
                .toRight("Missing authorization code in JARM response")
    } yield code

  private def verifiedClaims(
      jarmToken: String,
      expectedIssuer: String,
      clientId: String
  )(using keySource: JWKSource[SecurityContext]): Either[String, JWTClaimsSet] = {
    val processor = new DefaultJWTProcessor[SecurityContext]()
    processor.setJWSKeySelector(
      new JWSVerificationKeySelector(JWSAlgorithm.ES256, keySource)
    )
    processor.setJWTClaimsSetVerifier(
      new DefaultJWTClaimsVerifier(
        clientId,
        new JWTClaimsSet.Builder().issuer(expectedIssuer).build(),
        Set("exp").asJava
      )
    )
    Try(processor.process(jarmToken, null)).toEither.left.map(_.getMessage)
  }

}
