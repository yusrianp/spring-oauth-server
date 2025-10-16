package com.example.demo.controller;

import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import com.example.demo.dto.ResponseDTO;
import com.example.demo.process.Jwt;

@RestController
public class OAuthController {

	private static final Logger log = LogManager.getLogger(OAuthController.class);

	private final Jwt jwt;

	private static final String CLIENT_ID = "myclient";
	private static final String CLIENT_SECRET = "mysecret";

	public OAuthController(Jwt jwt) {
		this.jwt = jwt;
	}

	@PostMapping(consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
	@RequestMapping("/token")
	public ResponseEntity<ResponseDTO> token(@RequestParam("grant_type") String grantType,
			@RequestHeader("Authorization") String authHeader) throws NoSuchAlgorithmException {

		log.info("=== Start Process Generate Token ===");
		log.info("header req : " + authHeader);
		log.info("body req : " + grantType);

		// 1. Cek grant_type
		if (!"client_credentials".equals(grantType)) {
			return ResponseEntity.badRequest().build();
		}

		// 2. Decode Basic Auth header
		if (authHeader == null || !authHeader.startsWith("Basic ")) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
		}

		String base64Credentials = authHeader.substring("Basic ".length());
		byte[] decodedBytes = Base64.getDecoder().decode(base64Credentials);
		String credentials = new String(decodedBytes, StandardCharsets.ISO_8859_1);
		String[] parts = credentials.split(":", 2);
		if (parts.length != 2) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
		}

		String clientId = parts[0];
		String clientSecret = parts[1];

		// 3. Validasi client_id/client_secret
		if (!CLIENT_ID.equals(clientId) || !CLIENT_SECRET.equals(clientSecret)) {
			return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
		}

		// 4. Generate JWT token
		String token = jwt.generateToken(clientId);

		ResponseDTO respDto = new ResponseDTO(token, "Bearer", 3000);

		log.info("Body Resp : " + respDto);

		log.info("== End Process");

		return ResponseEntity.ok(respDto);

	}

	@GetMapping("/.well-known/openid-configuration")
	public Map<String, Object> openidConfiguration() {

		log.info("=== Start Process Openid Config ===");

		Map<String, Object> config = new HashMap<>();
		config.put("issuer", "https://localhost:8000");
		config.put("jwks_uri", "https://localhost:8000/.well-known/jwks.json");

		log.info("Body Resp : " + config);

		log.info("== End Process");

		return config;
	}

	@GetMapping("/.well-known/jwks.json")
	public Map<String, Object> jwks() {

		log.info("=== Start Process Well Known Jwks ===");

		RSAPublicKey publicKey = jwt.publicKey;

		Map<String, Object> jwk = new HashMap<>();
		jwk.put("kty", "RSA");
		jwk.put("use", "sig");
		jwk.put("alg", "RS256");
		jwk.put("kid", "demo-key");
		jwk.put("n", Base64.getUrlEncoder().encodeToString(publicKey.getModulus().toByteArray()));
		jwk.put("e", Base64.getUrlEncoder().encodeToString(publicKey.getPublicExponent().toByteArray()));

		Map<String, Object> keys = new HashMap<>();
		keys.put("keys", List.of(jwk));

		log.info("Body Resp : " + keys);

		log.info("== End Process");
		return keys;
	}

}
