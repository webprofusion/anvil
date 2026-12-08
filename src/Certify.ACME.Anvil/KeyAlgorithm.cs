using System;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X9;

namespace Certify.ACME.Anvil
{
    /// <summary>
    /// The supported algorithms.
    /// </summary>
    public enum KeyAlgorithm
    {
        /// <summary>
        /// RSASSA-PKCS1-v1_5 using SHA-256.
        /// </summary>
        RS256,

        /// <summary>
        /// ECDSA using P-256 and SHA-256.
        /// </summary>
        ES256,

        /// <summary>
        /// ECDSA using P-384 and SHA-384.
        /// </summary>
        ES384,

        /// <summary>
        /// ECDSA using P-521 and SHA-512.
        /// </summary>
        ES512,

        /// <summary>
        /// ML-DSA-44 (FIPS 204).
        /// </summary>
        MLDSA44,

        /// <summary>
        /// ML-DSA-65 (FIPS 204).
        /// </summary>
        MLDSA65,

        /// <summary>
        /// ML-DSA-87 (FIPS 204).
        /// </summary>
        MLDSA87,
    }

    /// <summary>
    /// Helper methods for <see cref="KeyAlgorithm"/>.
    /// </summary>
    public static class KeyAlgorithmExtensions
    {
        /// <summary>
        /// Get the JWS name of the <paramref name="algorithm"/>.
        /// </summary>
        /// <param name="algorithm">The algorithm.</param>
        /// <returns></returns>
        public static string ToJwsAlgorithm(this KeyAlgorithm algorithm)
        {
            if (!Enum.IsDefined(typeof(KeyAlgorithm), algorithm))
            {
                throw new ArgumentException(nameof(algorithm));
            }

            switch (algorithm)
            {
                case KeyAlgorithm.MLDSA44:
                    return "ML-DSA-44";
                case KeyAlgorithm.MLDSA65:
                    return "ML-DSA-65";
                case KeyAlgorithm.MLDSA87:
                    return "ML-DSA-87";
                default:
                    return algorithm.ToString();
            }
        }

        internal static string ToPkcsObjectId(this KeyAlgorithm algo)
        {
            switch (algo)
            {
                case KeyAlgorithm.RS256:
                    return PkcsObjectIdentifiers.Sha256WithRsaEncryption.Id;
                case KeyAlgorithm.ES256:
                    return X9ObjectIdentifiers.ECDsaWithSha256.Id;
                case KeyAlgorithm.ES384:
                    return X9ObjectIdentifiers.ECDsaWithSha384.Id;
                case KeyAlgorithm.ES512:
                    return X9ObjectIdentifiers.ECDsaWithSha512.Id;
                case KeyAlgorithm.MLDSA44:
                    return NistObjectIdentifiers.id_ml_dsa_44.Id;
                case KeyAlgorithm.MLDSA65:
                    return NistObjectIdentifiers.id_ml_dsa_65.Id;
                case KeyAlgorithm.MLDSA87:
                    return NistObjectIdentifiers.id_ml_dsa_87.Id;
            }

            return null;
        }
    }
}
