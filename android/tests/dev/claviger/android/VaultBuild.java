package dev.claviger.android;

import android.content.Context;
import java.io.File;
import java.io.FileInputStream;
import java.net.URI;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocketFactory;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

final class VaultBuild {
    static VaultClient client(Context context) { return new VaultClient(fixtureTrust(context)); }

    static boolean isFixtureCredentialCaller(Context context, String caller, String origin) {
        return context.getPackageName().equals("dev.claviger.android.fixture") && caller.equals(context.getPackageName()) &&
                ("https://selector.claviger.invalid:8443".equals(origin) || "https://selector.claviger.invalid:8444".equals(origin)
                        || "https://localhost:19426".equals(origin));
    }

    static void armLostEdit(Context context, String origin) throws Exception {
        armFault(context, origin, "lost-edit-response");
    }

    static void armLostLifecycle(Context context, String origin) throws Exception {
        armFault(context, origin, "lost-lifecycle-response");
    }

    static void armLostCreate(Context context, String origin) throws Exception {
        armFault(context, origin, "lost-create-response");
    }

    private static void armFault(Context context, String origin, String fault) throws Exception {
        if (!origin.matches("https://localhost:[0-9]+")) throw new IllegalArgumentException("Use the loopback fixture.");
        HttpsURLConnection connection = (HttpsURLConnection)new URI(origin + "/fixture/fault/" + fault)
                .toURL().openConnection();
        try {
            connection.setSSLSocketFactory(fixtureTrust(context));
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(5000);
            connection.setReadTimeout(5000);
            connection.setRequestMethod("POST");
            if (connection.getResponseCode() != 204) throw new IllegalStateException("Could not arm the fixture fault.");
        } finally {
            connection.disconnect();
        }
    }

    private static SSLSocketFactory fixtureTrust(Context context) {
        File pem = new File(context.getFilesDir(), "fixture.crt");
        if (!pem.isFile()) return null;
        try {
            KeyStore certificates = KeyStore.getInstance(KeyStore.getDefaultType());
            certificates.load(null);
            try (FileInputStream stream = new FileInputStream(pem)) {
                certificates.setCertificateEntry("fixture", CertificateFactory.getInstance("X.509").generateCertificate(stream));
            }
            TrustManagerFactory managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            managers.init(certificates);
            SSLContext tls = SSLContext.getInstance("TLS");
            tls.init(null, managers.getTrustManagers(), null);
            return tls.getSocketFactory();
        } catch (Exception error) {
            throw new IllegalStateException("Fixture TLS setup failed.", error);
        }
    }
}
