namespace Certify.ACME.Anvil.Acme
{
    /// <summary>
    /// The result of fetching an optional alternate certificate chain, which the ACME server may not have available yet.
    /// </summary>
    public class OptionalCertificateChain
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="OptionalCertificateChain"/> class.
        /// </summary>
        /// <param name="chain">The certificate chain, or null if it is not available yet.</param>
        /// <param name="retryAfter">The delay in seconds before trying again.</param>
        public OptionalCertificateChain(CertificateChain chain, int retryAfter)
        {
            Chain = chain;
            RetryAfter = retryAfter;
        }

        /// <summary>
        /// Gets the certificate chain, or null if it is not available yet.
        /// </summary>
        public CertificateChain Chain { get; }

        /// <summary>
        /// Gets the delay in seconds the server asked for before trying again, or zero if not supplied.
        /// </summary>
        public int RetryAfter { get; }
    }
}
