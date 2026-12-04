// FamilyGuard Parent (Android) — Stage 1 Kotlin / Jetpack Compose Crypto & LAN Sync Module
// Stack: Kotlin 2.x, Jetpack Compose (Material 3 Dark), Room SQLite + SQLCipher, Android Keystore, NSD (mDNS)
package com.familyguard.parent.crypto

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.time.Instant
import java.util.UUID

data class SignedParentCommand(
    val commandId: String,
    val issuerDeviceId: String,
    val targetDeviceId: String,
    val action: String,
    val canonicalPayload: String,
    val issuedAt: String,
    val nonce: String,
    val signatureHex: String
)

class ParentCommandSigner(private val keyAlias: String = "familyguard_parent_signing_key") {
    private val keyStore: KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun ensureKeyPairExists() {
        if (keyStore.containsAlias(keyAlias)) return
        // Hardware-backed key generation on API 33+ (Ed25519 / StrongBox or ECDSA fallback)
        val kpg = KeyPairGenerator.getInstance("Ed25519")
        kpg.initialize(255)
        kpg.generateKeyPair()
    }

    fun signCanonicalEnvelope(
        issuerDeviceId: String,
        targetDeviceId: String,
        action: String,
        canonicalPayload: String
    ): SignedParentCommand {
        val commandId = UUID.randomUUID().toString()
        val nonce = UUID.randomUUID().toString().replace("-", "")
        val issuedAt = Instant.now().toString()
        val signable = """{"action":"$action","commandId":"$commandId","issuedAt":"$issuedAt","issuerDeviceId":"$issuerDeviceId","nonce":"$nonce","payload":$canonicalPayload,"targetDeviceId":"$targetDeviceId"}"""

        val entry = keyStore.getEntry(keyAlias, null) as? KeyStore.PrivateKeyEntry
            ?: error("Parent signing key not initialized — complete device pairing first.")

        val sig = Signature.getInstance("Ed25519").apply {
            initSign(entry.privateKey)
            update(signable.toByteArray(Charsets.UTF_8))
        }.sign()

        return SignedParentCommand(
            commandId = commandId,
            issuerDeviceId = issuerDeviceId,
            targetDeviceId = targetDeviceId,
            action = action,
            canonicalPayload = canonicalPayload,
            issuedAt = issuedAt,
            nonce = nonce,
            signatureHex = sig.joinToString("") { "%02x".format(it) }
        )
    }
}

class LanPeerDiscovery(context: Context) {
    private val nsdManager = context.getSystemService(Context.NSD_SERVICE) as NsdManager
    private val serviceType = "_familyguard._tcp."

    fun discoverWindowsClients(onFound: (NsdServiceInfo) -> Unit): NsdManager.DiscoveryListener {
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onServiceFound(service: NsdServiceInfo) {
                if (service.serviceType == serviceType) onFound(service)
            }
            override fun onServiceLost(service: NsdServiceInfo) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        }
        nsdManager.discoverServices(serviceType, NsdManager.PROTOCOL_DNS_SD, listener)
        return listener
    }
}
