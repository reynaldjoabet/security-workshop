package workshop

import java.net.URI
import java.security.Key
import java.util.concurrent.ConcurrentHashMap

import scala.jdk.CollectionConverters.*
import scala.util.Try

import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.jwk.source.JWKSourceBuilder
import com.nimbusds.jose.jwk.JWKMatcher
import com.nimbusds.jose.jwk.JWKSelector
import com.nimbusds.jose.proc.JWSKeySelector
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.KeySourceException
import com.nimbusds.jwt.proc.JWTClaimsSetAwareJWSKeySelector
import com.nimbusds.jwt.JWTClaimsSet

trait TenantRegistry {
  def getJwksUrlForIssuer(issuer: String): Option[String]
}

class MultiTenantKeySelector(tenantRegistry: TenantRegistry)
    extends JWTClaimsSetAwareJWSKeySelector[SecurityContext] {

  // One source per JWKS URL: the source caches the keys, so a new one per token would fetch them again
  // for every token. The URLs come from our own registry, so the map can't be filled from outside.
  private val keySources = new ConcurrentHashMap[String, JWKSource[SecurityContext]]()

  override def selectKeys(
      header: JWSHeader,
      claimsSet: JWTClaimsSet,
      context: SecurityContext
  ): java.util.List[? <: Key] = {
    val issuer        = claimsSet.getIssuer
    val tenantJwksUrl = Option(issuer)
      .flatMap(tenantRegistry.getJwksUrlForIssuer)
      .getOrElse(throw new KeySourceException(s"Unknown tenant: $issuer"))

    val keySource = keySources.computeIfAbsent(
      tenantJwksUrl,
      url => JWKSourceBuilder.create[SecurityContext](URI.create(url).toURL()).build()
    )
    // Matches the key's type, algorithm and use as well as its id
    val selector = new JWKSelector(JWKMatcher.forJWSHeader(header))
    keySource
      .get(selector, context)
      .asScala
      .flatMap(jwk => Try(jwk.toECKey.toECPublicKey).toOption)
      .toList
      .asJava
  }

}

// Plug this into your ConfigurableJWTProcessor
// processor.setJWTClaimsSetAwareJWSKeySelector(new MultiTenantKeySelector(registry))
