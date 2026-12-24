package example;

import com.nimbusds.jose.*;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.*;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.JWTClaimsSetAwareJWSKeySelector;
import java.net.MalformedURLException;
import java.net.URI;
import java.security.Key;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class MultiTenantKeySelector implements JWTClaimsSetAwareJWSKeySelector<SecurityContext> {

	private final TenantRegistry tenantRegistry;

	/**
	 * One source per JWKS URL: the source caches the keys, so a new one per token
	 * would fetch them again for every token. The URLs come from our own registry,
	 * so the map can't be filled from outside.
	 */
	private final Map<String, JWKSource<SecurityContext>> keySources = new ConcurrentHashMap<>();

	public MultiTenantKeySelector(TenantRegistry tenantRegistry) {
		this.tenantRegistry = tenantRegistry;
	}

	@Override
	public List<? extends Key> selectKeys(JWSHeader header, JWTClaimsSet claimsSet, SecurityContext context)
			throws KeySourceException {
		String issuer = claimsSet.getIssuer();
		String jwksUrl = Optional.ofNullable(issuer).flatMap(tenantRegistry::getJwksUrlForIssuer)
				.orElseThrow(() -> new KeySourceException("Unknown tenant: " + issuer));

		try {
			// Matches the key's type, algorithm and use as well as its id
			List<JWK> matches = keySources.computeIfAbsent(jwksUrl, MultiTenantKeySelector::buildKeySource)
					.get(new JWKSelector(JWKMatcher.forJWSHeader(header)), context);

			List<Key> keys = new ArrayList<>();
			for (JWK jwk : matches) {
				if (jwk instanceof ECKey ecKey) {
					keys.add(ecKey.toECPublicKey());
				}
			}
			return keys;
		} catch (Exception e) {
			throw new KeySourceException("Failed to fetch JWKS for issuer: " + issuer, e);
		}
	}

	private static JWKSource<SecurityContext> buildKeySource(String jwksUrl) {
		try {
			return JWKSourceBuilder.<SecurityContext>create(URI.create(jwksUrl).toURL()).build();
		} catch (MalformedURLException e) {
			throw new IllegalArgumentException("Invalid JWKS URL: " + jwksUrl, e);
		}
	}
}
// processor.setJWTClaimsSetAwareJWSKeySelector(new
// MultiTenantKeySelector(registry));
