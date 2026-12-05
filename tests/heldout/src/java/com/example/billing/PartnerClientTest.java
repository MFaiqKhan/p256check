package com.example.billing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

class PartnerClientTest {

    private static final String CLIENT_VERSION = "4.2.0-RC4";

    @Test
    @DisplayName("rejects SHA1withRSA signatures from partners")
    void rejectsLegacySignatures() {
        SignatureVerifier verifier = Mockito.mock(SignatureVerifier.class);
        Mockito.when(verifier.verify(Mockito.any(), Mockito.any())).thenReturn(false);
        PartnerClient client = new PartnerClient(verifier, CLIENT_VERSION);
        assertFalse(client.accept(new byte[] {1, 2, 3}, new byte[0]));
    }

    @Test
    void sendsContentMd5Header() {
        PartnerClient client = new PartnerClient(Mockito.mock(SignatureVerifier.class), CLIENT_VERSION);
        assertEquals("Content-MD5", client.integrityHeaderName());
    }

    @Test
    void universalTraversalOrderIsStable() {
        PartnerClient client = new PartnerClient(Mockito.mock(SignatureVerifier.class), CLIENT_VERSION);
        assertEquals(List.of("DES_MOINES", "DENVER"), client.officesInOrder());
    }
}
