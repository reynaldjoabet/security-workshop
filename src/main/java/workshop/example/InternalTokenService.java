package example;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.*;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jwt.*;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import java.time.Instant;
import java.util.*;

public class InternalTokenService {

	private final OctetSequenceKey activeKey; // from Vault / AWS Secrets Manager
	private final OctetSequenceKey retiringKey; // retained during rotation window, null outside it

	public InternalTokenService(OctetSequenceKey activeKey, OctetSequenceKey retiringKey) {
		this.activeKey = activeKey;
		this.retiringKey = retiringKey;
	}

	public String issueInternalToken(String fromService, String toService, Map<String, Object> claims)
			throws JOSEException {
		JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder();
		claims.forEach(builder::claim);

		// After the caller's claims, so that those can't replace iss, aud or exp
		builder.issuer(fromService).audience(toService).jwtID(UUID.randomUUID().toString())
				.issueTime(Date.from(Instant.now())).expirationTime(Date.from(Instant.now().plusSeconds(30))); // very
																												// short —
																												// internal
																												// only

		SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID(activeKey.getKeyID()).build(),
				builder.build());
		jwt.sign(new MACSigner(activeKey));
		return jwt.serialize();
	}

	/**
	 * Tries active key first, falls back to retiring key (supports zero-downtime
	 * rotation)
	 */
	public JWTClaimsSet verifyInternalToken(String token, String expectedAudience) throws Exception {
		SignedJWT jwt = SignedJWT.parse(token);
		String kid = jwt.getHeader().getKeyID();

		OctetSequenceKey key = activeKey.getKeyID().equals(kid) ? activeKey : retiringKey;
		if (key == null || !jwt.verify(new MACVerifier(key))) {
			throw new SecurityException("Invalid internal service token");
		}

		JWTClaimsSet claims = jwt.getJWTClaimsSet();
		new DefaultJWTClaimsVerifier<>(null, Set.of("exp")).verify(claims, null); // refuses expired tokens
		if (!claims.getAudience().contains(expectedAudience)) {
			throw new SecurityException("Token not intended for service: " + expectedAudience);
		}
		return claims;
	}
}
