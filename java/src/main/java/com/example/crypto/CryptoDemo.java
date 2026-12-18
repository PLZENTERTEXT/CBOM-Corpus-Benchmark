package com.example.crypto;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.CBCBlockCipher;
import org.bouncycastle.crypto.paddings.PKCS7Padding;
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;

public class CryptoDemo {

    public static KeyPair rsaKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // GT-J1
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    public static byte[] aesGcm(byte[] data) throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey key = kg.generateKey();
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); // GT-J2
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return c.doFinal(data);
    }

    public static byte[] aesEcb(byte[] data) throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(128);
        SecretKey key = kg.generateKey();
        Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding"); // GT-J3
        c.init(Cipher.ENCRYPT_MODE, key);
        return c.doFinal(data);
    }

    public static byte[] sha256(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data); // GT-J4
    }

    public static byte[] md5(byte[] data) throws Exception {
        return MessageDigest.getInstance("MD5").digest(data); // GT-J5
    }

    public static byte[] ecdsaSign(byte[] data) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC"); // GT-J6
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();
        Signature s = Signature.getInstance("SHA256withECDSA"); // GT-J7
        s.initSign(kp.getPrivate());
        s.update(data);
        return s.sign();
    }

    public static byte[] bcAesCbc(byte[] data) throws Exception {
        byte[] key = new byte[16];
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(key);
        new SecureRandom().nextBytes(iv);
        PaddedBufferedBlockCipher bc = new PaddedBufferedBlockCipher(
                CBCBlockCipher.newInstance(AESEngine.newInstance()), new PKCS7Padding()); // GT-J8
        bc.init(true, new ParametersWithIV(new KeyParameter(key), iv));
        byte[] out = new byte[bc.getOutputSize(data.length)];
        int n = bc.processBytes(data, 0, data.length, out, 0);
        bc.doFinal(out, n);
        return out;
    }

    public static void main(String[] args) throws Exception {
        byte[] d = "hello".getBytes(StandardCharsets.UTF_8);
        rsaKeyPair();
        aesGcm(d);
        aesEcb(d);
        sha256(d);
        md5(d);
        ecdsaSign(d);
        bcAesCbc(d);
        System.out.println("ok");
    }
}
