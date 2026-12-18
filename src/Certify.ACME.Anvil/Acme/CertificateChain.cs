using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Org.BouncyCastle.X509;

namespace Certify.ACME.Anvil.Acme
{
    /// <summary>
    /// Represents the certificate chain downloaded from ACME server.
    /// </summary>
    public class CertificateChain
    {
        private const string BeginProperties = "-----BEGIN CERTIFICATE PROPERTIES-----";
        private const string EndProperties = "-----END CERTIFICATE PROPERTIES-----";

        /// <summary>
        /// Initializes a new instance of the <see cref="CertificateChain"/> class.
        /// </summary>
        /// <param name="certificateChain">The certificate chain, optionally preceded by its certificate properties.</param>
        /// <exception cref="AcmeException">If there is no certificate in the chain.</exception>
        public CertificateChain(string certificateChain)
        {
            certificateChain = certificateChain ?? string.Empty;

            var propertiesStart = certificateChain.IndexOf(BeginProperties, StringComparison.Ordinal);
            var propertiesEnd = certificateChain.IndexOf(EndProperties, StringComparison.Ordinal);
            if (propertiesStart >= 0 && propertiesEnd > propertiesStart)
            {
                // keep the properties apart from the certificates, most software which reads a chain does not expect them
                propertiesEnd += EndProperties.Length;
                Properties = certificateChain.Substring(propertiesStart, propertiesEnd - propertiesStart);
                certificateChain = certificateChain.Remove(propertiesStart, propertiesEnd - propertiesStart);
            }

            var certificates = certificateChain
                .Split(new[] { "-----END CERTIFICATE-----" }, StringSplitOptions.RemoveEmptyEntries)
                .Where(c => !string.IsNullOrWhiteSpace(c))
                .Select(c => c + "-----END CERTIFICATE-----")
                .ToList();

            if (certificates.Count == 0)
            {
                throw new AcmeException("The certificate chain does not contain a certificate.");
            }

            Certificate = new CertificateContent(certificates.First());
            Issuers = certificates.Skip(1).Select(c => new CertificateContent(c)).ToArray();
        }

        /// <summary>
        /// Gets or sets the certificate.
        /// </summary>
        /// <value>
        /// The certificate.
        /// </value>
        public IEncodable Certificate { get; }

        /// <summary>
        /// Gets or sets the issuers.
        /// </summary>
        /// <value>
        /// The issuers.
        /// </value>
        public IList<IEncodable> Issuers { get; }

        /// <summary>
        /// Gets the certificate properties supplied with the chain (a CERTIFICATE PROPERTIES PEM block), or null if there
        /// were none. A TLS server can use these to select between certificates, see draft-ietf-tls-trust-anchor-ids.
        /// </summary>
        public string Properties { get; }

        /// <summary>
        /// Gets the URLs of further certificate chains for the same order which may not be available yet, such as a
        /// landmark-relative Merkle Tree Certificate. Use <see cref="IOrderContext.DownloadOptionalAlternate"/> to fetch
        /// each one. These are in addition to this chain and do not replace it.
        /// </summary>
        public IReadOnlyList<Uri> OptionalAlternates { get; internal set; } = new Uri[0];

        /// <summary>
        /// Checks if the certificate chain is signed by a preferred issuer.
        /// </summary>
        /// <param name="preferredChain">The name of the preferred issuer</param>
        /// <param name="matchAny">If true, all certs in chain will be checked for matching issuer, otherwise only last cert in chain is used</param>
        /// <returns>true if a certificate in the chain is issued by preferredChain or preferredChain is empty</returns>
        public bool MatchesPreferredChain(string preferredChain, bool matchAny = false)
        {
            if (string.IsNullOrEmpty(preferredChain))
                return true;

            var certParser = new X509CertificateParser();
            var allcerts = Issuers.Select(x => x.ToPem()).ToList();
            allcerts.Insert(0, Certificate.ToPem());

            if (!matchAny)
            {
                //last cert in chain has matching issuer
                var pem = allcerts.Last();
                var cert = certParser.ReadCertificate(Encoding.UTF8.GetBytes(pem));
                if (cert.IssuerDN.GetValueList().Contains(preferredChain))
                {
                    return true;
                }
                else
                {
                    return false;
                }

            }
            else
            {
                // any cert has a matching issuer
                foreach (var pem in allcerts)
                {
                    var cert = certParser.ReadCertificate(Encoding.UTF8.GetBytes(pem));
                    if (cert.IssuerDN.GetValueList().Contains(preferredChain))
                        return true;
                }
            }

            return false;
        }
    }

}
