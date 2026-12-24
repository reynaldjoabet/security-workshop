import java.security.interfaces.{RSAPrivateKey, RSAPublicKey}
import java.util.Date

import com.nimbusds.jose.{JWSAlgorithm, JWSHeader}
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import workshop.TestKeys

// OpenBanking has no package, so neither does its test
class OpenBankingSpec extends munit.FunSuite {

  private val keys                      = TestKeys.rsaKeyPair()
  private val publicKey: RSAPublicKey   = keys.getPublic.asInstanceOf[RSAPublicKey]
  private val privateKey: RSAPrivateKey = keys.getPrivate.asInstanceOf[RSAPrivateKey]

  private def accepts(audience: String, expires: Date): Boolean = {
    val claims = new JWTClaimsSet.Builder()
      .issuer("https://myapp.com")
      .audience(audience)
      .expirationTime(expires)
      .build()
    val jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).build(), claims)
    jwt.sign(new RSASSASigner(privateKey))
    OpenBanking.verifyToken(jwt.serialize(), publicKey)
  }

  test("verifyToken refuses expired tokens and other audiences") {
    assert(OpenBanking.verifyToken(OpenBanking.createSignedToken(privateKey), publicKey))
    assert(accepts("https://api.mybank.com", TestKeys.inSeconds(300)))
    assert(!accepts("https://api.mybank.com", TestKeys.inSeconds(-300)))
    assert(!accepts("https://other.com", TestKeys.inSeconds(300)))
  }

}
