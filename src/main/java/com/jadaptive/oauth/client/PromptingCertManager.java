package com.jadaptive.oauth.client;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.text.MessageFormat;
import java.util.Base64;
import java.util.Collection;
import java.util.List;
import java.util.ResourceBundle;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import javax.naming.InvalidNameException;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

public abstract class PromptingCertManager implements CertManager {
	
	static Logger log = System.getLogger(PromptingCertManager.class.getName());

	public static enum PromptType {
        NONE,
        INFORMATION,
        WARNING,
        CONFIRMATION,
        ERROR
    } 

	private SSLContext sslContext;
	private SSLParameters sslParameters;
	private final boolean strictSSL;
	private final X509TrustManager pkixTrustManager;

	protected final ResourceBundle bundle;

	public PromptingCertManager(ResourceBundle bundle) {
		this(bundle, "true".equals(System.getProperty("oauth2.strictSSL", "true")));
	}

	public PromptingCertManager(ResourceBundle bundle, boolean strictSSL) {
		this.bundle = bundle;
		this.strictSSL = strictSSL;
		this.pkixTrustManager = createPkixTrustManager();
		installCertificateVerifier();
	}

	private static X509TrustManager createPkixTrustManager() {
		try {
			TrustManagerFactory factory = TrustManagerFactory.getInstance("PKIX");
			factory.init((KeyStore) null);
			for (TrustManager trustManager : factory.getTrustManagers()) {
				if (trustManager instanceof X509TrustManager x509TrustManager) {
					return x509TrustManager;
				}
			}
			throw new IllegalStateException("No X509 trust manager is available for PKIX.");
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException("Could not initialise PKIX trust manager.", e);
		}
	}

	@Override
	public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
		throw new UnsupportedOperationException();
	}

	protected boolean isStrictSSL() {
		return strictSSL;
	}

	@Override
	public final void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
		if (!isStrictSSL()) {
			return;
		}
		if (chain == null || chain.length == 0) {
			throw new CertificateException("The server did not provide a certificate chain.");
		}

		X509Certificate leaf = chain[0];
		String leafKey = hash(leaf.getPublicKey().getEncoded());
		if (isAccepted(leafKey)) {
			log.log(Level.DEBUG, "Accepting server certificate because its key was previously accepted.");
			return;
		}

		CertificateException validityFailure = null;
		X509Certificate invalidCertificate = null;
		for (X509Certificate certificate : chain) {
			try {
				if (log.isLoggable(Level.DEBUG)) {
					log.log(Level.DEBUG, "Validating: {}", certificate);
				}
				certificate.checkValidity();
			} catch (CertificateExpiredException | CertificateNotYetValidException e) {
				validityFailure = e;
				invalidCertificate = certificate;
				break;
			}
		}

		try {
			pkixTrustManager.checkServerTrusted(chain, authType);
			if (validityFailure != null) {
				throw validityFailure;
			}
			return;
		} catch (CertificateException trustFailure) {
			CertificateException failure = validityFailure == null ? trustFailure : validityFailure;
			X509Certificate certificate = invalidCertificate == null ? leaf : invalidCertificate;
			String encodedKey = hash(certificate.getPublicKey().getEncoded());
			if (isAccepted(encodedKey)) {
				log.log(Level.DEBUG, "Accepting server certificate because its key was previously accepted.");
				return;
			}

			String title;
			String content;
			if (failure instanceof CertificateExpiredException) {
				title = bundleString("certificate.certificateExpired.title", "Expired certificate");
				content = bundleString("certificate.certificateExpired.content", "The server certificate for {0} has expired: {1}");
			} else if (failure instanceof CertificateNotYetValidException) {
				title = bundleString("certificate.certificateNotYetValid.title", "Certificate is not yet valid");
				content = bundleString("certificate.certificateNotYetValid.content", "The server certificate for {0} is not yet valid: {1}");
			} else {
				title = bundleString("certificate.invalidCertificate.title", "Invalid certificate");
				content = bundleString("certificate.invalidCertificate.content", "The server certificate for {0} could not be verified: {1}");
			}

			boolean accepted = prompt(failure, title, content, encodedKey,
					certificate.getSubjectX500Principal().toString());
			if (accepted) {
				accept(encodedKey);
				return;
			}
			reject(encodedKey);
			throw failure;
		}
	}

	private boolean prompt(CertificateException failure, String title, String content, String encodedKey,
			String hostname) throws CertificateException {
		if (isToolkitThread()) {
			return promptForCertificate(PromptType.WARNING, title, content, encodedKey, hostname,
					failure.getMessage());
		}

		AtomicBoolean result = new AtomicBoolean(false);
		AtomicReference<RuntimeException> runtimeFailure = new AtomicReference<>();
		AtomicReference<Error> errorFailure = new AtomicReference<>();
		Semaphore semaphore = new Semaphore(0);
		try {
			runOnToolkitThread(() -> {
				try {
					result.set(promptForCertificate(PromptType.WARNING, title, content, encodedKey, hostname,
							failure.getMessage()));
				} catch (RuntimeException e) {
					runtimeFailure.set(e);
				} catch (Error e) {
					errorFailure.set(e);
				} finally {
					semaphore.release();
				}
			});
			semaphore.acquire();
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw failure;
		}
		if (errorFailure.get() != null) {
			throw errorFailure.get();
		}
		if (runtimeFailure.get() != null) {
			throw runtimeFailure.get();
		}
		return result.get();
	}

	private String bundleString(String key, String fallback) {
		return bundle == null || !bundle.containsKey(key) ? fallback : bundle.getString(key);
	}

	public abstract boolean isAccepted(String encodedKey);

	public abstract void accept(String encodedKey);

	public abstract void reject(String encodedKey);

	private void installCertificateVerifier() {
		if (!isStrictSSL()) {
			untrustedCertWarning();
		}

		try {
			sslContext = SSLContext.getInstance("TLS");
			sslContext.init(null, new TrustManager[] { this }, new java.security.SecureRandom());
			sslParameters = sslContext.getDefaultSSLParameters();
			sslParameters.setEndpointIdentificationAlgorithm("HTTPS");
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException("Could not initialise SSL.", e);
		}
	}

	@Override
	public SSLContext getSSLContext() {
		return sslContext;
	}

	@Override
	public X509Certificate[] getAcceptedIssuers() {
		return pkixTrustManager.getAcceptedIssuers();
	}
	
	@Override
	public synchronized boolean verify(String hostname, SSLSession session) {
		log.log(Level.DEBUG, "Verify hostname {}: {}", hostname, session);
		if (!isStrictSSL())
			return true;

		/* Already been accepted? */
		String encodedKey;
		try {
			X509Certificate x509Certificate = (X509Certificate) session.getPeerCertificates()[0];
			encodedKey = hash(x509Certificate.getPublicKey().getEncoded());
		} catch (SSLPeerUnverifiedException e) {
			throw new IllegalStateException("Failed to extract certificate.", e);
		}

		try {
			if (isAccepted(encodedKey)) {
				log.log(Level.DEBUG,
						"Accepting certificate for hostname {}, it has previously been accepted: {}", hostname,
						session);
				return true;
			}

			verifyHostname(session);
			return true;
		} catch (SSLPeerUnverifiedException sslpue) {
			String title = bundleString("certificate.invalidCertificate.title", "Invalid certificate");
			String content = bundleString("certificate.invalidCertificate.content",
					"The server certificate for {0} could not be verified: {1}");
			if (isToolkitThread()) {
				boolean ok = promptForCertificate(PromptType.WARNING, title, content, encodedKey, hostname,
						sslpue.getMessage());
				if (ok) {
					accept(encodedKey);
				} else {
					reject(encodedKey);
				}
				return ok;
			}

			AtomicBoolean result = new AtomicBoolean(false);
			AtomicReference<RuntimeException> runtimeFailure = new AtomicReference<>();
			AtomicReference<Error> errorFailure = new AtomicReference<>();
			Semaphore semaphore = new Semaphore(0);
			try {
				runOnToolkitThread(() -> {
					try {
						result.set(promptForCertificate(PromptType.WARNING, title, content, encodedKey, hostname,
								sslpue.getMessage()));
					} catch (RuntimeException e) {
						runtimeFailure.set(e);
					} catch (Error e) {
						errorFailure.set(e);
					} finally {
						semaphore.release();
					}
				});
				semaphore.acquire();
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				reject(encodedKey);
				return false;
			}
			if (errorFailure.get() != null) {
				throw errorFailure.get();
			}
			if (runtimeFailure.get() != null) {
				throw runtimeFailure.get();
			}
			boolean ok = result.get();
			if (ok) {
				accept(encodedKey);
			} else {
				reject(encodedKey);
			}
			return ok;
		}
	}

	protected void untrustedCertWarning() {
		log.log(Level.WARNING,
				"NOT FOR PRODUCTION USE. All SSL certificates will be trusted regardless of status. This should only be used for testing.");
	}
	
	protected void verifyHostname(SSLSession sslSession) throws SSLPeerUnverifiedException {
		try {
			String hostname = sslSession.getPeerHost();
			X509Certificate serverCertificate = (X509Certificate) sslSession.getPeerCertificates()[0];

			Collection<List<?>> subjectAltNames = serverCertificate.getSubjectAlternativeNames();

			if (isIpv4Address(hostname)) {
				/*
				 * IP addresses are not handled as part of RFC 6125. We use the RFC 2818
				 * (Section 3.1) behaviour: we try to find it in an IP address Subject Alt.
				 * Name.
				 */
				for (List<?> sanItem : subjectAltNames) {
					/*
					 * Each item in the SAN collection is a 2-element list. See <a href=
					 * "http://docs.oracle.com/javase/7/docs/api/java/security/cert/X509Certificate.html#getSubjectAlternativeNames%28%29"
					 * >X509Certificate.getSubjectAlternativeNames()</a>. The first element in each
					 * list is a number indicating the type of entry. Type 7 is for IP addresses.
					 */
					if ((sanItem.size() == 2) && ((Integer) sanItem.get(0) == 7)
							&& (hostname.equalsIgnoreCase((String) sanItem.get(1)))) {
						return;
					}
				}
				throw new SSLPeerUnverifiedException(MessageFormat
						.format(bundle.getString("certificate.verify.error.noIpv4HostnameMatch"), hostname));
			} else {
				boolean anyDnsSan = false;
				for (List<?> sanItem : subjectAltNames) {
					/*
					 * Each item in the SAN collection is a 2-element list. See <a href=
					 * "http://docs.oracle.com/javase/7/docs/api/java/security/cert/X509Certificate.html#getSubjectAlternativeNames%28%29"
					 * >X509Certificate.getSubjectAlternativeNames()</a>. The first element in each
					 * list is a number indicating the type of entry. Type 2 is for DNS names.
					 */
					if ((sanItem.size() == 2) && ((Integer) sanItem.get(0) == 2)) {
						anyDnsSan = true;
						if (matchHostname(hostname, (String) sanItem.get(1))) {
							return;
						}
					}
				}

				/*
				 * If there were not any DNS Subject Alternative Name entries, we fall back on
				 * the Common Name in the Subject DN.
				 */
				if (!anyDnsSan) {
					String commonName = getCommonName(serverCertificate);
					if (commonName != null && matchHostname(hostname, commonName)) {
						return;
					}
				}

				throw new SSLPeerUnverifiedException(MessageFormat
						.format(bundle.getString("certificate.verify.error.noSanHostnameMatch"), hostname));
			}
		} catch (CertificateParsingException e) {
			/*
			 * It's quite likely this exception would have been thrown in the trust manager
			 * before this point anyway.
			 */

			throw new SSLPeerUnverifiedException(
					MessageFormat.format(bundle.getString("certificate.verify.error.failedToParse"), e.getMessage()));
		}
	}

	public boolean matchHostname(String hostname, String certificateName) {
		if (hostname.equalsIgnoreCase(certificateName)) {
			return true;
		}
		String[] certificateNameLabels = certificateName.split("\\.");
		String[] hostnameLabels = hostname.split("\\.");
		if (certificateNameLabels.length != hostnameLabels.length) {
			return false;
		}
		for (int i = 1; i < certificateNameLabels.length; i++) {
			if (!hostnameLabels[i].equalsIgnoreCase(certificateNameLabels[i])) {
				return false;
			}
		}
		return certificateNameLabels.length > 1 && "*".equals(certificateNameLabels[0]);
	}

	public String getCommonName(X509Certificate cert) {
		try {
			LdapName ldapName = new LdapName(cert.getSubjectX500Principal().getName());
			/*
			 * Looking for the "most specific CN" (i.e. the last).
			 */
			String cn = null;
			for (Rdn rdn : ldapName.getRdns()) {
				if ("CN".equalsIgnoreCase(rdn.getType())) {
					cn = rdn.getValue().toString();
				}
			}
			return cn;
		} catch (InvalidNameException e) {
			return null;
		}
	}

	public boolean isIpv4Address(String hostname) {
		String[] ipSections = hostname.split("\\.");
		if (ipSections.length != 4) {
			return false;
		}
		for (String ipSection : ipSections) {
			try {
				int num = Integer.parseInt(ipSection);
				if (num < 0 || num > 255) {
					return false;
				}
			} catch (NumberFormatException e) {
				return false;
			}
		}
		return true;
	}

	protected abstract boolean isToolkitThread();

	protected abstract void runOnToolkitThread(Runnable r);

	public abstract boolean promptForCertificate(PromptType alertType, String title, String content, String key,
			String hostname, String message);
	
	public abstract void save(String encodedKey);

	@Override
	public SSLParameters getSSLParameters() {
		return sslParameters;
	}
	


	static String hash(byte[] in) {
		try {
			var md = MessageDigest.getInstance("SHA-1");
			md.update(in);
			byte[] bytes = md.digest();
			return Base64.getEncoder().encodeToString(bytes);
		} catch (Exception e) {
			throw new IllegalStateException("Failed to hash.", e);
		}
	}
}
