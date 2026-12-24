package example;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.source.*;
import com.nimbusds.jose.proc.*;
import com.nimbusds.jwt.*;
import com.nimbusds.jwt.proc.*;
import java.net.MalformedURLException;
import java.net.URI;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class KeyFederation {

	/**
	 * Issuer → JWKS URL mapping. Lazily fetch keys from each partner. Cache them
	 * for performance.
	 */
	private final Map<String, JWKSource<SecurityContext>> issuerToKeySource = new ConcurrentHashMap<>();

	/**
	 * Multi-tenanted validation: each issuer (partner) can have different
	 * algorithms, key sizes, rotation policies.
	 *
	 * @param audience our own identifier: a partner's token for somebody else is
	 *                 refused
	 */
	public JWTClaimsSet validateFederatedToken(String token, KeyFederationRegistry registry, String audience)
			throws Exception {
		SignedJWT jwt = SignedJWT.parse(token);
		// Extract issuer from unverified claims (safe — we validate with the issuer's
		// own keys below)
		String issuer = jwt.getJWTClaimsSet().getIssuer();
		if (issuer == null) {
			throw new SecurityException("Token has no issuer");
		}

		// Lazy load: fetch JWKS for this issuer only if not cached
		JWKSource<SecurityContext> keySource = issuerToKeySource.computeIfAbsent(issuer, iss -> {
			String jwksUrl = registry.getJwksUrlForIssuer(iss);
			if (jwksUrl == null) {
				throw new SecurityException("Unknown issuer: " + iss);
			}

			try {
				// Wrap with caching and retry
				return JWKSourceBuilder.<SecurityContext>create(URI.create(jwksUrl).toURL())
						.cache(15 * 60 * 1000L, 15 * 1000L).refreshAheadCache(60 * 1000L, true).retrying(true).build();
			} catch (MalformedURLException e) {
				throw new IllegalArgumentException("Invalid JWKS URL: " + jwksUrl, e);
			}
		});

		// Validate with partner's keys
		DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
		// Our list, not the algorithm the token names: public-key signatures only
		processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.Family.SIGNATURE, keySource));
		processor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(audience, null, Set.of("iss", "exp")));

		return processor.process(token, null);
	}
}
