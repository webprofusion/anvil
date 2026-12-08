using System;
using System.Collections.Generic;
using System.IO;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;

namespace Certify.ACME.Anvil.Crypto
{
    /// <summary>
    /// Provider for known key algorithms
    /// </summary>
    public class KeyAlgorithmProvider
    {
        private static readonly Dictionary<KeyAlgorithm, IKeyAlgorithm> keyAlgorithms = new Dictionary<KeyAlgorithm, IKeyAlgorithm>()
        {
            { KeyAlgorithm.ES256, new EllipticCurveAlgorithm("P-256", "SHA-256withECDSA", "SHA256") },
            { KeyAlgorithm.ES384, new EllipticCurveAlgorithm("P-384", "SHA-384withECDSA", "SHA384") },
            { KeyAlgorithm.ES512, new EllipticCurveAlgorithm("P-521", "SHA-512withECDSA", "SHA512") },
            { KeyAlgorithm.RS256, new RS256Algorithm() },
            { KeyAlgorithm.MLDSA44, new MLDsaAlgorithm(KeyAlgorithm.MLDSA44, MLDsaParameters.ml_dsa_44, "ML-DSA-44") },
            { KeyAlgorithm.MLDSA65, new MLDsaAlgorithm(KeyAlgorithm.MLDSA65, MLDsaParameters.ml_dsa_65, "ML-DSA-65") },
            { KeyAlgorithm.MLDSA87, new MLDsaAlgorithm(KeyAlgorithm.MLDSA87, MLDsaParameters.ml_dsa_87, "ML-DSA-87") },
        };

        /// <summary>
        /// Get signer for given algorithm
        /// </summary>
        /// <param name="algorithm"></param>
        /// <returns></returns>
        /// <exception cref="ArgumentException"></exception>
        public IKeyAlgorithm Get(KeyAlgorithm algorithm) =>
            keyAlgorithms.TryGetValue(algorithm, out var signer) ? signer : throw new ArgumentException(nameof(algorithm));

        /// <summary>
        /// Get key from the provider PEM
        /// </summary>
        /// <param name="pem"></param>
        /// <returns></returns>
        /// <exception cref="NotSupportedException"></exception>
        public IKey GetKey(string pem)
        {
            using (var reader = new StringReader(pem))
            {
                using (var pemReader = new PemReader(reader))
                {
                    var untyped = pemReader.ReadObject();
                    switch (untyped)
                    {
                        case AsymmetricCipherKeyPair keyPair:
                            return ReadKey(keyPair.Private);
                        case AsymmetricKeyParameter keyParam:
                            return ReadKey(keyParam);
                        default:
                            throw new NotSupportedException();
                    }
                }
            }
        }

        /// <summary>
        /// Get key from the provided DER bytes
        /// </summary>
        /// <param name="der"></param>
        /// <returns></returns>
        public IKey GetKey(byte[] der)
        {
            var keyParam = PrivateKeyFactory.CreateKey(der);
            return ReadKey(keyParam);
        }

        /// <summary>
        /// Get key pair from der
        /// </summary>
        /// <param name="der"></param>
        /// <returns></returns>
        public (KeyAlgorithm, AsymmetricCipherKeyPair) GetKeyPair(byte[] der)
        {
            var keyParam = PrivateKeyFactory.CreateKey(der);
            return ParseKey(keyParam);
        }

        private static (KeyAlgorithm, AsymmetricCipherKeyPair) ParseKey(AsymmetricKeyParameter keyParam)
        {
            if (keyParam is RsaPrivateCrtKeyParameters)
            {
                var privateKey = (RsaPrivateCrtKeyParameters)keyParam;
                var publicKey = new RsaKeyParameters(false, privateKey.Modulus, privateKey.PublicExponent);
                return (KeyAlgorithm.RS256, new AsymmetricCipherKeyPair(publicKey, keyParam));
            }
            else if (keyParam is ECPrivateKeyParameters privateKey)
            {
                var domain = privateKey.Parameters;
                var q = domain.G.Multiply(privateKey.D);

                DerObjectIdentifier curveId;
                KeyAlgorithm algo;
                switch (domain.Curve.FieldSize)
                {
                    case 256:
                        curveId = SecObjectIdentifiers.SecP256r1;
                        algo = KeyAlgorithm.ES256;
                        break;
                    case 384:
                        curveId = SecObjectIdentifiers.SecP384r1;
                        algo = KeyAlgorithm.ES384;
                        break;
                    case 521:
                        curveId = SecObjectIdentifiers.SecP521r1;
                        algo = KeyAlgorithm.ES512;
                        break;
                    default:
                        throw new NotSupportedException();
                }

                var publicKey = new ECPublicKeyParameters("EC", q, curveId);
                return (algo, new AsymmetricCipherKeyPair(publicKey, keyParam));
            }
            else if (keyParam is MLDsaPrivateKeyParameters mlDsaPrivateKey)
            {
                KeyAlgorithm algo;
                if (mlDsaPrivateKey.Parameters == MLDsaParameters.ml_dsa_44)
                {
                    algo = KeyAlgorithm.MLDSA44;
                }
                else if (mlDsaPrivateKey.Parameters == MLDsaParameters.ml_dsa_65)
                {
                    algo = KeyAlgorithm.MLDSA65;
                }
                else if (mlDsaPrivateKey.Parameters == MLDsaParameters.ml_dsa_87)
                {
                    algo = KeyAlgorithm.MLDSA87;
                }
                else
                {
                    throw new NotSupportedException();
                }

                var publicKey = mlDsaPrivateKey.GetPublicKey();
                return (algo, new AsymmetricCipherKeyPair(publicKey, mlDsaPrivateKey));
            }
            else
            {
                throw new NotSupportedException();
            }
        }

        private static IKey ReadKey(AsymmetricKeyParameter keyParam)
        {
            var (algo, keyPair) = ParseKey(keyParam);
            return new AsymmetricCipherKey(algo, keyPair);
        }
    }
}
