/*
Copyright � 2025 Keyfactor

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

using Google.Cloud.Security.PrivateCA.V1;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Keyfactor.AnyGateway.Extensions;
using Keyfactor.CAPlugin.Toolkit.Config;
using Keyfactor.Logging;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;
using System;
using System.Collections.Generic;
using System.Linq;
using X509Extension = Google.Cloud.Security.PrivateCA.V1.X509Extension;

namespace Keyfactor.Extensions.CAPlugin.GCPCAS.Client
{
    public class CreateCertificateRequestBuilder : ICreateCertificateRequestBuilder
    {
        ILogger _logger = LogHandler.GetClassLogger<CreateCertificateRequestBuilder>();

        private string _csrString;
        private string _certificateTemplate;
        private string _subject;
        private Dictionary<string, string[]> _sans;
        private int _certificateLifetimeDays = GCPCASPluginConfig.DefaultCertificateLifetime;

        // Store additional extensions
        private List<Google.Cloud.Security.PrivateCA.V1.X509Extension> _additionalExtensions = new List<X509Extension>();

        /// <summary>
        /// Set when <c>CertificateLifetimeDays</c> was present but not a whole number, so the default was kept (Decided
        /// 2026-12-03, Q16). The plugin puts it into the enrollment result message. The text does not repeat the value.
        /// </summary>
        public string LifetimeWarning { get; private set; }

        internal static string LifetimeIgnoredWarning(int defaultDays) =>
            $"{GCPCASPluginConfig.EnrollmentParametersConstants.CertificateLifetimeDays} was not a whole number and was ignored; the default of {defaultDays} days was used.";

        // Trace text for request content: a fingerprint and size, never the content (AGENTS rule 7).
        private static string Masked(string text) => Redactor.Csr(text ?? "");

        public ICreateCertificateRequestBuilder WithCsr(string csr)
        {
            _logger.MethodEntry();
            _csrString = csr;
            _logger.MethodExit();
            return this;
        }

        public ICreateCertificateRequestBuilder WithEnrollmentProductInfo(EnrollmentProductInfo productInfo)
        {
            _logger.MethodEntry();
            if (productInfo.ProductID == GCPCASPluginConfig.NoTemplateName)
            {
                _certificateTemplate = null;
                _logger.LogDebug($"{GCPCASPluginConfig.NoTemplateName} template selected.");
            }
            else
            {
                _logger.LogDebug($"Configuring request with {productInfo.ProductID} Certificate Template.");
                _certificateTemplate = productInfo.ProductID;
            }

            if (productInfo.ProductParameters != null)
            {
                _logger.LogDebug($"Parsing Custom Enrollment Parameters");

                if (productInfo.ProductParameters.TryGetValue(GCPCASPluginConfig.EnrollmentParametersConstants.CertificateLifetimeDays, out string certificateLifetimeDaysString))
                {
                    // Decided 2026-12-03 (Q16): a value that is not a whole number keeps the default and the requester is
                    // told. The old code let TryParse overwrite the default with 0 (baseline S1). A whole number of any
                    // size or sign is taken as before (zero and negative values: Proposed, not changed).
                    if (int.TryParse(certificateLifetimeDaysString, out int requestedDays))
                    {
                        _certificateLifetimeDays = requestedDays;
                        _logger.LogDebug($"Using validity of {_certificateLifetimeDays} days.");
                    }
                    else
                    {
                        LifetimeWarning = LifetimeIgnoredWarning(GCPCASPluginConfig.DefaultCertificateLifetime);
                        _logger.LogWarning($"{GCPCASPluginConfig.EnrollmentParametersConstants.CertificateLifetimeDays} is not a whole number; using the default validity of {GCPCASPluginConfig.DefaultCertificateLifetime} days.");
                    }
                }

                _logger.LogTrace($"Looping through extensions for Auto Enrollment Params");
                // Extract Additional Extensions
                foreach (var param in productInfo.ProductParameters)
                {
                    if (param.Key.StartsWith("ExtensionData"))
                    {
                        string oid = param.Key.Replace("ExtensionData-", ""); // Extract OID from key
                        string base64Value = param.Value;

                        _logger.LogTrace($"Loggin oid and value {oid} {Masked(base64Value)}");
                        if (oid != "2.5.29.17") //can't send Sans as an extension to google, they do not like this and you will get an error
                        {
                            var extension = CreateX509Extension(oid, base64Value);
                            if (extension != null)
                            {
                                _logger.LogTrace($"Adding Extension");
                                _additionalExtensions.Add(extension);
                            }
                        }
                    }
                }
            }
            _logger.MethodExit();
            return this;
        }

        public ICreateCertificateRequestBuilder WithEnrollmentType(EnrollmentType enrollmentType)
        {
            _logger.MethodEntry();
            _logger.MethodExit();
            return this;
        }

        public ICreateCertificateRequestBuilder WithRequestFormat(RequestFormat requestFormat)
        {
            _logger.MethodEntry();
            if (requestFormat != RequestFormat.PKCS10)
            {
                throw new Exception($"Unsupported CSR format: {requestFormat}");
            }
            _logger.MethodExit();
            return this;
        }

        public ICreateCertificateRequestBuilder WithSans(Dictionary<string, string[]> san)
        {
            _logger.MethodEntry();
            _sans = new Dictionary<string, string[]>();

            if (san != null && san.Count > 0)
            {
                foreach (var kvp in san)
                {
                    if (kvp.Value != null && kvp.Value.Length > 0)
                    {
                        _logger.LogTrace($"San Type: {kvp.Key}, Values: {kvp.Value.Length} value(s) {Masked(string.Join(", ", kvp.Value))}");
                        _sans[kvp.Key] = kvp.Value;
                    }
                }

                _logger.LogTrace($"Found {_sans.Count} SAN types");
            }
            _logger.MethodExit();
            return this;
        }

        public ICreateCertificateRequestBuilder WithSubject(string subject)
        {
            _logger.MethodEntry();
            if (!string.IsNullOrWhiteSpace(subject))
            {
                _logger.LogTrace($"Found subject {Masked(subject)}");
                _subject = subject;
            }
            _logger.MethodExit();
            return this;
        }

        public CreateCertificateRequest Build(string locationId, string projectId, string caPool, string caId = null)
        {
            _logger.MethodEntry();

            CaPoolName caPoolName = new CaPoolName(projectId, locationId, caPool);

            CertificateConfig certConfig = new CertificateConfig();
            certConfig.SubjectConfig = new CertificateConfig.Types.SubjectConfig();

            if (!string.IsNullOrEmpty(_subject))
            {
                _logger.LogTrace($"Subject {Masked(_subject)}");
                Subject parsedSubject = SubjectParser.ParseFromString(_subject);
                _logger.LogTrace($"Parsed Subject {Masked(JsonConvert.SerializeObject(parsedSubject))}");
                certConfig.SubjectConfig.Subject = parsedSubject;
            }

            if (_sans != null && _sans.Count > 0)
            {
                _logger.LogTrace($"Getting Subject Alt Names from typed dictionary");
                SubjectAltNames parsedSubjectAltNames = SubjectAltNamesParser.ParseFromTypedDictionary(_sans);
                _logger.LogTrace($"Parsed AltNames {Masked(JsonConvert.SerializeObject(parsedSubjectAltNames))}");
                certConfig.SubjectConfig.SubjectAltName = parsedSubjectAltNames;
            }

            if (!string.IsNullOrEmpty(_csrString))
            {
                _logger.LogTrace($"Putting Csr in public key {Masked(_csrString)}");
                ByteString csrByteString = ByteString.CopyFromUtf8(_csrString);

                certConfig.PublicKey = new PublicKey
                {
                    Format = PublicKey.Types.KeyFormat.Pem,
                    Key = csrByteString
                };
                _logger.LogTrace($"Serialized PublicKey {Masked(JsonConvert.SerializeObject(certConfig.PublicKey))}");
            }

            certConfig.X509Config = new X509Parameters();

            if (_additionalExtensions.Count > 0)
            {
                _logger.LogTrace($"Adding additional Extensions");
                _logger.LogTrace($"Serialized Additional Extensions {_additionalExtensions.Count} extension(s) {Masked(JsonConvert.SerializeObject(_additionalExtensions))}");
                certConfig.X509Config.AdditionalExtensions.AddRange(_additionalExtensions);
            }

            _logger.LogTrace($"Creating The Certificate");
            Certificate theCertificate = new Certificate
            {
                Lifetime = Duration.FromTimeSpan(new TimeSpan(_certificateLifetimeDays, 0, 0, 0)),
                Config = certConfig
            };
            _logger.LogTrace($"Serialized theCertificate {Masked(JsonConvert.SerializeObject(theCertificate))}");

            if (!string.IsNullOrWhiteSpace(_certificateTemplate))
            {
                CertificateTemplateName template = new CertificateTemplateName(projectId, locationId, _certificateTemplate);
                theCertificate.CertificateTemplate = template.ToString();
                _logger.LogTrace($"Serialized theCertificate after template {Masked(JsonConvert.SerializeObject(theCertificate))}");
            }

            CreateCertificateRequest theRequest = new CreateCertificateRequest
            {
                ParentAsCaPoolName = caPoolName,
                CertificateId = Guid.NewGuid().ToString(),
                Certificate = theCertificate,
            };

            if (!string.IsNullOrEmpty(caId))
            {
                theRequest.IssuingCertificateAuthorityId = caId.ToString();
                _logger.LogTrace($"Set IssuingCertificateAuthority to {theRequest.IssuingCertificateAuthorityId}");
            }

            _logger.MethodExit();
            return theRequest;
        }


        /// <summary>
        /// Creates a properly formatted X509Extension from an OID and Base64-encoded value.
        /// </summary>
        private X509Extension CreateX509Extension(string oid, string base64EncodedValue)
        {
            try
            {
                _logger.MethodEntry();
                // Decode the Base64-encoded value
                byte[] decodedBytes = Convert.FromBase64String(base64EncodedValue);
                _logger.MethodExit();
                // Create the X.509 extension with the correct format
                return new X509Extension
                {
                    ObjectId = new ObjectId
                    {
                        ObjectIdPath = { oid.Split('.').Select(int.Parse) }  // Convert OID to int array
                    },
                    Value = ByteString.CopyFrom(decodedBytes)  // Store properly DER-encoded value
                };
            }
            catch (Exception ex)
            {
                _logger.LogError($"Error processing extension {oid}: {ex.Message}");
                return null;
            }
        }

    }
}