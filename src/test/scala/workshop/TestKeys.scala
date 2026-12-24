package workshop

import java.net.InetSocketAddress
import java.security.{KeyPair, KeyPairGenerator}
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.concurrent.atomic.AtomicInteger
import java.util.Date

import com.nimbusds.jose.{JWSAlgorithm, JWSHeader}
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.{Curve, ECKey, JWKSet}
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jwt.{JWTClaimsSet, SignedJWT}
import com.sun.net.httpserver.HttpServer
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.{JcaX509CertificateConverter, JcaX509v3CertificateBuilder}
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

object TestKeys {

  def ecKey(id: String): ECKey = new ECKeyGenerator(Curve.P_256).keyID(id).generate()

  def rsaKeyPair(): KeyPair = {
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(2048)
    generator.generateKeyPair()
  }

  def inSeconds(seconds: Long): Date = Date.from(Instant.now().plusSeconds(seconds))

  def sign(claims: JWTClaimsSet, key: ECKey): String = {
    val jwt =
      new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(key.getKeyID).build(), claims)
    jwt.sign(new ECDSASigner(key))
    jwt.serialize()
  }

  def certificate(
      subject: String,
      keys: KeyPair,
      issuer: String,
      issuerKeys: KeyPair,
      notAfter: Date = inSeconds(3600)
  ): X509Certificate =
    new JcaX509CertificateConverter().getCertificate(
      new JcaX509v3CertificateBuilder(
        new X500Name(s"CN=$issuer"),
        java.math.BigInteger.ONE,
        inSeconds(-7200),
        notAfter,
        new X500Name(s"CN=$subject"),
        keys.getPublic
      ).build(new JcaContentSignerBuilder("SHA256withRSA").build(issuerKeys.getPrivate))
    )

  /**
    * Serves the keys on a local port and counts the requests
    */
  def withJwksServer[A](keys: JWKSet)(use: (String, AtomicInteger) => A): A = {
    val requests = new AtomicInteger()
    val server   = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0)
    val body     = keys.toString.getBytes("UTF-8") // public keys only
    val _        = server.createContext(
      "/",
      exchange => {
        val _ = requests.incrementAndGet()
        exchange.sendResponseHeaders(200, body.length.toLong)
        exchange.getResponseBody.write(body)
        exchange.close()
      }
    )
    server.start()
    try use(s"http://127.0.0.1:${server.getAddress.getPort}/jwks.json", requests)
    finally server.stop(0)
  }

}
