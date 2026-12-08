using System;
using System.IO;
using System.Text;
using Certify.ACME.Anvil.Pkcs;
using Org.BouncyCastle.Pkcs;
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
        [InlineData(KeyAlgorithm.MLDSA44)]
        [InlineData(KeyAlgorithm.MLDSA65)]
        [InlineData(KeyAlgorithm.MLDSA87)]
        public void CanSignDataAndRejectJwk(KeyAlgorithm algorithm)
        {
            var provider = new KeyAlgorithmProvider();
            var key = KeyFactory.NewKey(algorithm);
            var signer = provider.Get(algorithm).CreateSigner(key);

            var sig = signer.SignData(Encoding.UTF8.GetBytes("test payload"));
            Assert.NotNull(sig);
            Assert.NotEmpty(sig);

            Assert.Throws<NotSupportedException>(() => _ = key.JsonWebKey);
        }
    }
}
