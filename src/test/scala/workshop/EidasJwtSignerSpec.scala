package workshop

import com.nimbusds.jwt.JWTClaimsSet

class EidasJwtSignerSpec extends munit.FunSuite {

  private val anchorKeys = TestKeys.rsaKeyPair()
  private val leafKeys   = TestKeys.rsaKeyPair()
  private val otherKeys  = TestKeys.rsaKeyPair()
  private val anchor     = TestKeys.certificate("QTSP", anchorKeys, "QTSP", anchorKeys)
  private val leaf       = TestKeys.certificate("Bank", leafKeys, "QTSP", anchorKeys)
  private val claims     = new JWTClaimsSet.Builder().subject("payment-1").build()

  private def validate(token: String): Either[String, String] =
    EidasJwtSigner.validateQSealCertificate(token, anchor).map(_.getSubject)

  test("accepts a token signed with a certificate from the trust anchor") {
    val token = EidasJwtSigner.signWithQSealCertificate(claims, leaf, leafKeys.getPrivate).get
    assertEquals(validate(token), Right("payment-1"))
  }

  test("refuses a token signed with a key other than the certificate's") {
    val token = EidasJwtSigner.signWithQSealCertificate(claims, leaf, otherKeys.getPrivate).get
    assertEquals(validate(token), Left("Invalid signature"))
  }

  test("refuses a certificate that only copies the trust anchor's name") {
    val forged = TestKeys.certificate("Bank", otherKeys, "QTSP", otherKeys)
    val token  = EidasJwtSigner.signWithQSealCertificate(claims, forged, otherKeys.getPrivate).get
    assertEquals(validate(token), Left("Certificate not signed by trust anchor"))
  }

  test("refuses an expired certificate") {
    val expired =
      TestKeys.certificate("Bank", leafKeys, "QTSP", anchorKeys, TestKeys.inSeconds(-60))
    val token = EidasJwtSigner.signWithQSealCertificate(claims, expired, leafKeys.getPrivate).get
    assertEquals(validate(token), Left("Certificate expired or not yet valid"))
  }

  test("refuses another algorithm") {
    val token = TestKeys.sign(claims, TestKeys.ecKey("k"))
    assertEquals(validate(token), Left("Unexpected algorithm: ES256"))
  }

}
