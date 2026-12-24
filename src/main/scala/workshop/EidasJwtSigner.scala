package workshop

import java.security.cert.X509Certificate
import java.security.interfaces.RSAPublicKey
import java.security.MessageDigest

import scala.jdk.CollectionConverters.*
import scala.util.Try

import com.nimbusds.jose.{Option as _, *}
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jose.util.X509CertUtils
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import javax.security.auth.x500.X500Principal

object EidasJwtSigner {

  private given CanEqual[X500Principal, X500Principal] = CanEqual.derived
  private given CanEqual[JWSAlgorithm, JWSAlgorithm]   = CanEqual.derived

  def signWithQSealCertificate(
      claims: JWTClaimsSet,
      qSealCert: X509Certificate,
      privateKey: java.security.PrivateKey
  ): Try[String] = Try {
    // Include the eIDAS QSeal certificate in the x5c header for non-repudiation
    val certList =
      List(com.nimbusds.jose.util.Base64.encode(qSealCert.getEncoded)).asJava

    val header = new JWSHeader.Builder(JWSAlgorithm.PS256)
      .x509CertChain(certList)   // eIDAS x5c requirement
      .x509CertSHA256Thumbprint( // x5t#S256 for fast lookup
        Base64URL.encode(
          MessageDigest.getInstance("SHA-256").digest(qSealCert.getEncoded)
        )
      )
      .build()

    val signer = new RSASSASigner(privateKey)
    val jwt    = new SignedJWT(header, claims)
    jwt.sign(signer)
    jwt.serialize()
  }

  /**
    * Accepts a PS256 token whose x5c certificate was issued directly by the trust anchor. It does
    * not check revocation, the certificate's eIDAS statements, or the token's `exp`.
    */
  def validateQSealCertificate(
      token: String,
      trustAnchor: X509Certificate
  ): Either[String, JWTClaimsSet] =
    for {
      jwt <- attempt(SignedJWT.parse(token))
      _   <- Either.cond(
             jwt.getHeader.getAlgorithm == JWSAlgorithm.PS256,
             (),
             s"Unexpected algorithm: ${jwt.getHeader.getAlgorithm}"
           )
      leafCert  <- leafCertificate(jwt)
      _         <- validateIssuedBy(leafCert, trustAnchor)
      publicKey <- leafCert.getPublicKey match {
                     case key: RSAPublicKey => Right(key)
                     case _                 => Left("Certificate does not hold an RSA key")
                   }
      // verify answers false for a wrong signature, it doesn't throw
      verified <- attempt(jwt.verify(new RSASSAVerifier(publicKey)))
      _        <- Either.cond(verified, (), "Invalid signature")
      claims   <- attempt(jwt.getJWTClaimsSet)
    } yield claims

  private def attempt[A](body: => A): Either[String, A] =
    Try(body).toEither.left.map(_.getMessage)

  private def leafCertificate(jwt: SignedJWT): Either[String, X509Certificate] =
    Option(jwt.getHeader.getX509CertChain)
      .flatMap(_.asScala.headOption)
      .flatMap(encoded => Option(X509CertUtils.parse(encoded.decode())))
      .toRight("Missing or malformed x5c certificate")

  // The issuer name alone proves nothing, anyone can write it into a certificate: the anchor's key
  // must have signed the certificate.
  private def validateIssuedBy(
      leafCert: X509Certificate,
      trustAnchor: X509Certificate
  ): Either[String, Unit] =
    for {
      _ <- Either.cond(
             leafCert.getIssuerX500Principal == trustAnchor.getSubjectX500Principal,
             (),
             s"Certificate not issued by trust anchor: ${trustAnchor.getSubjectX500Principal}"
           )
      _ <- Try(leafCert.verify(trustAnchor.getPublicKey)).toEither.left
             .map(_ => "Certificate not signed by trust anchor")
      _ <- Try {
             leafCert.checkValidity()
             trustAnchor.checkValidity()
           }.toEither.left.map(_ => "Certificate expired or not yet valid")
    } yield ()

}
