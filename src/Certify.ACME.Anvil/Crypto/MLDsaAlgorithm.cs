using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Certify.ACME.Anvil.Crypto
{
    internal sealed class MLDsaAlgorithm : IKeyAlgorithm
    {
        private readonly KeyAlgorithm algorithm;
        private readonly MLDsaParameters parameters;
        private readonly string signingAlgorithm;

        public MLDsaAlgorithm(KeyAlgorithm algorithm, MLDsaParameters parameters, string signingAlgorithm)
        {
            this.algorithm = algorithm;
            this.parameters = parameters;
            this.signingAlgorithm = signingAlgorithm;
        }

        public ISigner CreateSigner(IKey key) => new MLDsaSigner(key, signingAlgorithm);

        public IKey GenerateKey(int? keySize = null)
        {
            var generator = new MLDsaKeyPairGenerator();
            generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), parameters));
            var keyPair = generator.GenerateKeyPair();
            return new AsymmetricCipherKey(algorithm, keyPair);
        }
    }
}
