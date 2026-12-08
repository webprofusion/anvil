using System;
using Org.BouncyCastle.Crypto.Parameters;

namespace Certify.ACME.Anvil.Crypto
{
    internal sealed class MLDsaSigner : AsymmetricCipherSigner
    {
        public MLDsaSigner(IKey key, string signingAlgorithm)
            : base(key)
        {
            if (!(Key.KeyPair.Private is MLDsaPrivateKeyParameters))
            {
                throw new ArgumentException("The given key is not an ML-DSA private key.", nameof(key));
            }

            SigningAlgorithm = signingAlgorithm;
        }

        protected override string SigningAlgorithm { get; }

        protected override string HashAlgorithm => "SHA256";
    }
}
