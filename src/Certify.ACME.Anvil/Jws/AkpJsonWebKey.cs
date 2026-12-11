using Newtonsoft.Json;

namespace Certify.ACME.Anvil.Jws
{
    /// <summary>
    /// Represents a JWK using Algorithm Key Pair (AKP), as defined in RFC 9964 for ML-DSA.
    /// Property serialization order is lexicographical per RFC 7638 ("alg", "kty", "pub").
    /// </summary>
    /// <seealso cref="Certify.ACME.Anvil.Jws.JsonWebKey" />
    internal class AkpJsonWebKey : JsonWebKey
    {
        /// <summary>
        /// Gets or sets the JOSE algorithm identifier for the key pair (e.g. ML-DSA-44, ML-DSA-65, ML-DSA-87).
        /// </summary>
        [JsonProperty("alg", Order = 1)]
        internal string Algorithm { get; set; }

        /// <summary>
        /// Gets or sets the base64url-encoded public key bytes.
        /// </summary>
        [JsonProperty("pub", Order = 3)]
        internal string PublicKey { get; set; }
    }
}
