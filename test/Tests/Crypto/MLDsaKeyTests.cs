using System;
using System.IO;
using System.Text;
using Certify.ACME.Anvil.Json;
using Certify.ACME.Anvil.Jws;
using Certify.ACME.Anvil.Pkcs;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Xunit;

namespace Certify.ACME.Anvil.Crypto
{
    public class MLDsaKeyTests
    {
        [Theory]
        [InlineData(KeyAlgorithm.MLDSA44)]
        [InlineData(KeyAlgorithm.MLDSA65)]
        [InlineData(KeyAlgorithm.MLDSA87)]
        public void CanGenerateAndRoundTripDerAndPem(KeyAlgorithm algorithm)
        {
            var key = KeyFactory.NewKey(algorithm);
            Assert.Equal(algorithm, key.Algorithm);

            var der = key.ToDer();
            var fromDer = KeyFactory.FromDer(der);
            Assert.Equal(algorithm, fromDer.Algorithm);
            Assert.Equal(der, fromDer.ToDer());

            var pem = key.ToPem();
            Assert.Contains("BEGIN PRIVATE KEY", pem);

            var fromPem = KeyFactory.FromPem(pem);
            Assert.Equal(algorithm, fromPem.Algorithm);
            Assert.Equal(der, fromPem.ToDer());

            using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(pem)))
            {
                var keyInfo = KeyInfo.From(ms);
                Assert.Equal(der, keyInfo.PrivateKeyInfo);
            }
        }

        [Theory]
        [InlineData(KeyAlgorithm.MLDSA44)]
        [InlineData(KeyAlgorithm.MLDSA65)]
        [InlineData(KeyAlgorithm.MLDSA87)]
        public void CanGenerateAndVerifyCsr(KeyAlgorithm algorithm)
        {
            var key = KeyFactory.NewKey(algorithm);
            var csrBuilder = new CertificationRequestBuilder(key);
            csrBuilder.AddName("CN", "mldsa.example.com");
            csrBuilder.SubjectAlternativeNames.Add("mldsa.example.com");

            var csrDer = csrBuilder.Generate();
            var pkcs10 = new Pkcs10CertificationRequest(csrDer);

            Assert.True(pkcs10.Verify(), $"Expected valid {algorithm} CSR signature.");
            Assert.Equal(algorithm.ToPkcsObjectId(), pkcs10.SignatureAlgorithm.Algorithm.Id);
        }

        [Theory]
        [InlineData(KeyAlgorithm.MLDSA44, "ML-DSA-44", 1312, 2420)]
        [InlineData(KeyAlgorithm.MLDSA65, "ML-DSA-65", 1952, 3309)]
        [InlineData(KeyAlgorithm.MLDSA87, "ML-DSA-87", 2592, 4627)]
        public void CanExportAkpJwkThumbprintAndVerifyJws(KeyAlgorithm algorithm, string expectedAlg, int expectedPublicKeyBytes, int expectedSignatureBytes)
        {
            var key = KeyFactory.NewKey(algorithm);
            var jwk = Assert.IsType<AkpJsonWebKey>(key.JsonWebKey);

            Assert.Equal("AKP", jwk.KeyType);
            Assert.Equal(expectedAlg, jwk.Algorithm);
            Assert.False(string.IsNullOrWhiteSpace(jwk.PublicKey));

            var pubBytes = JwsConvert.FromBase64String(jwk.PublicKey);
            Assert.Equal(expectedPublicKeyBytes, pubBytes.Length);

            // RFC 7638 / RFC 9964 canonical JWK serialization order: alg, kty, pub
            var expectedCanonicalJson = $"{{\"alg\":\"{expectedAlg}\",\"kty\":\"AKP\",\"pub\":\"{jwk.PublicKey}\"}}";
            var actualJson = JsonConvert.SerializeObject(jwk, Formatting.None, JsonUtil.CreateSettings());
            Assert.Equal(expectedCanonicalJson, actualJson);

            var expectedThumbprint = JwsConvert.ToBase64String(
                DigestUtilities.CalculateDigest("SHA256", Encoding.UTF8.GetBytes(expectedCanonicalJson)));
            Assert.Equal(expectedThumbprint, key.Thumbprint());

            // Sign a JWS payload (like ACME newAccount with embedded jwk) and verify using only the JWK public bytes
            var jwsSigner = new JwsSigner(key);
            var jws = jwsSigner.Sign(
                new { termsOfServiceAgreed = true },
                keyId: null,
                url: new Uri("https://acme-staging-v02.api.letsencrypt.org/acme/new-acct"),
                nonce: "test-nonce");

            var protectedJson = Encoding.UTF8.GetString(JwsConvert.FromBase64String(jws.Protected));
            var protectedObj = JObject.Parse(protectedJson);
            Assert.Equal(expectedAlg, protectedObj["alg"]?.Value<string>());
            Assert.Equal("AKP", protectedObj["jwk"]?["kty"]?.Value<string>());
            Assert.Equal(expectedAlg, protectedObj["jwk"]?["alg"]?.Value<string>());
            Assert.Equal(jwk.PublicKey, protectedObj["jwk"]?["pub"]?.Value<string>());

            var signatureBytes = JwsConvert.FromBase64String(jws.Signature);
            Assert.Equal(expectedSignatureBytes, signatureBytes.Length);

            var signingInput = Encoding.ASCII.GetBytes($"{jws.Protected}.{jws.Payload}");
            var bcParams =
                algorithm == KeyAlgorithm.MLDSA44 ? MLDsaParameters.ml_dsa_44 :
                algorithm == KeyAlgorithm.MLDSA65 ? MLDsaParameters.ml_dsa_65 :
                MLDsaParameters.ml_dsa_87;

            var publicKeyFromJwk = MLDsaPublicKeyParameters.FromEncoding(bcParams, pubBytes);
            var verifier = SignerUtilities.GetSigner(expectedAlg);
            verifier.Init(false, publicKeyFromJwk);
            verifier.BlockUpdate(signingInput, 0, signingInput.Length);
            Assert.True(verifier.VerifySignature(signatureBytes), $"Expected JWS signature for {expectedAlg} to verify.");
        }

        [Theory]
        [InlineData(KeyAlgorithm.MLDSA44)]
        [InlineData(KeyAlgorithm.MLDSA65)]
        [InlineData(KeyAlgorithm.MLDSA87)]
        public void CanUseAccountKeyAndSaveKeyInfo(KeyAlgorithm algorithm)
        {
            var accountKey = new AccountKey(algorithm);
            Assert.Equal(algorithm, accountKey.Algorithm);
            Assert.IsType<AkpJsonWebKey>(accountKey.JsonWebKey);

            var exported = accountKey.Export();
            byte[] savedBytes;
            using (var ms = new MemoryStream())
            {
                exported.Save(ms);
                savedBytes = ms.ToArray();
            }

            using (var ms = new MemoryStream(savedBytes))
            {
                var reloadedInfo = KeyInfo.From(ms);
                var reloadedAccountKey = new AccountKey(reloadedInfo);
                Assert.Equal(algorithm, reloadedAccountKey.Algorithm);
                Assert.Equal(accountKey.Thumbprint(), reloadedAccountKey.Thumbprint());
            }
        }
    }
}
