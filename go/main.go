package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

func rsaKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 4096) // GT-G1
}

func ecdsaKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P521(), rand.Reader) // GT-G2
}

func aesCtr(data []byte) ([]byte, error) {
	key := make([]byte, 16)
	iv := make([]byte, aes.BlockSize)
	rand.Read(key)
	rand.Read(iv)
	block, err := aes.NewCipher(key) // GT-G3
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	cipher.NewCTR(block, iv).XORKeyStream(out, data) // GT-G4
	return out, nil
}

func digest(data []byte) [32]byte {
	return sha256.Sum256(data) // GT-G5
}

func chacha(data []byte) ([]byte, error) {
	key := make([]byte, chacha20poly1305.KeySize)
	rand.Read(key)
	aead, err := chacha20poly1305.New(key) // GT-G6
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	return aead.Seal(nil, nonce, data, nil), nil
}

func main() {
	d := []byte("hello")
	rsaKey()
	ecdsaKey()
	aesCtr(d)
	digest(d)
	chacha(d)
	fmt.Println("ok")
}
