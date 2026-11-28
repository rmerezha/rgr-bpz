package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

type HandshakePacket struct {
	Type        string `json:"type"`
	Message     string `json:"message,omitempty"`
	Random      string `json:"random,omitempty"`
	Certificate string `json:"certificate,omitempty"`
	Payload     string `json:"payload,omitempty"`
}

func main() {
	fmt.Println("=== TLS/SSL SERVER ===")

	serverCertPEM, serverPrivKey, err := generateCertificates()
	if err != nil {
		log.Fatalf("Failed to generate certificates: %v", err)
	}
	fmt.Println("[Init] Server X.509 certificate created and signed by CA (saved ca.crt).")

	listener, err := net.Listen("tcp", "localhost:8443")
	if err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
	defer listener.Close()

	fmt.Println("[Listening] Server is listening on localhost:8443...")

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("Connection error: %v", err)
			continue
		}
		go handleClient(conn, serverCertPEM, serverPrivKey)
	}
}

func handleClient(conn net.Conn, serverCertPEM []byte, serverPrivKey *rsa.PrivateKey) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	fmt.Printf("\n--- New connection from %s ---\n", conn.RemoteAddr())

	clientHello, err := readPacket(reader)
	if err != nil || clientHello.Type != "CLIENT_HELLO" {
		log.Printf("Error at step 1 (ClientHello): %v", err)
		return
	}
	clientRandom, err := hex.DecodeString(clientHello.Random)
	if err != nil {
		log.Printf("Invalid ClientRandom: %v", err)
		return
	}
	fmt.Printf("[Step 1] Received ClientHello: \"%s\" | ClientRandom: %s...\n",
		clientHello.Message, clientHello.Random[:16])

	serverRandom := make([]byte, 32)
	if _, err := rand.Read(serverRandom); err != nil {
		log.Printf("Failed to generate ServerRandom: %v", err)
		return
	}
	serverRandomHex := hex.EncodeToString(serverRandom)

	serverHello := HandshakePacket{
		Type:        "SERVER_HELLO",
		Message:     "server hello",
		Random:      serverRandomHex,
		Certificate: string(serverCertPEM),
	}
	if err := sendPacket(conn, serverHello); err != nil {
		log.Printf("Failed to send ServerHello: %v", err)
		return
	}
	fmt.Printf("[Step 2] Sent ServerHello: \"%s\" + X.509 certificate | ServerRandom: %s...\n",
		serverHello.Message, serverRandomHex[:16])

	keyExchange, err := readPacket(reader)
	if err != nil || keyExchange.Type != "CLIENT_KEY_EXCHANGE" {
		log.Printf("Error at step 4 (ClientKeyExchange): %v", err)
		return
	}
	encryptedPremaster, err := base64.StdEncoding.DecodeString(keyExchange.Payload)
	if err != nil {
		log.Printf("Failed to decode Premaster: %v", err)
		return
	}
	premasterSecret, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, serverPrivKey, encryptedPremaster, nil)
	if err != nil {
		log.Printf("Failed to decrypt Premaster: %v", err)
		return
	}
	fmt.Printf("[Step 4] Decrypted Premaster Secret (%d bytes): %x...\n",
		len(premasterSecret), premasterSecret[:8])

	sessionKey := deriveSessionKey(clientRandom, serverRandom, premasterSecret)
	fmt.Printf("[Step 5] Derived session key (AES-256): %x...\n", sessionKey[:8])

	clientFinished, err := readPacket(reader)
	if err != nil || clientFinished.Type != "CLIENT_FINISHED" {
		log.Printf("Error at step 6 (ClientFinished): %v", err)
		return
	}
	decryptedClientReady, err := decryptAESGCM(sessionKey, clientFinished.Payload)
	if err != nil || string(decryptedClientReady) != "ready" {
		log.Printf("Client readiness verification failed: %v (received: %s)", err, string(decryptedClientReady))
		return
	}
	fmt.Printf("[Step 6] Client confirmed readiness (decrypted): \"%s\"\n", string(decryptedClientReady))

	encryptedServerReady, err := encryptAESGCM(sessionKey, []byte("ready"))
	if err != nil {
		log.Printf("Failed to encrypt ServerFinished: %v", err)
		return
	}
	if err := sendPacket(conn, HandshakePacket{
		Type:    "SERVER_FINISHED",
		Payload: encryptedServerReady,
	}); err != nil {
		log.Printf("Failed to send ServerFinished: %v", err)
		return
	}
	fmt.Println("[Step 6] Server sent encrypted confirmation: \"ready\"")

	fmt.Println("[Step 7] TLS handshake completed! Secure channel (AES-256-GCM) is active.")
	fmt.Println("-------------------------------------------------------------------")

	msgCount := 0
	for {
		pkt, err := readPacket(reader)
		if err != nil {
			if errors.Is(err, io.EOF) {
				fmt.Println("[Channel] Client disconnected.")
			} else {
				log.Printf("[Channel] Read error: %v", err)
			}
			return
		}

		if pkt.Type != "SECURE_DATA" {
			continue
		}

		msgCount++
		plaintext, err := decryptAESGCM(sessionKey, pkt.Payload)
		if err != nil {
			log.Printf("[Decryption error] %v", err)
			continue
		}

		text := string(plaintext)
		fmt.Printf("\n[Message #%d]\n", msgCount)
		fmt.Printf("  Ciphertext (over network): %s...\n", truncate(pkt.Payload, 44))
		fmt.Printf("  Decrypted by server: %s\n", text)

		if strings.TrimSpace(strings.ToLower(text)) == "exit" {
			ackText := "Server is closing the secure connection. Goodbye!"
			encAck, _ := encryptAESGCM(sessionKey, []byte(ackText))
			_ = sendPacket(conn, HandshakePacket{Type: "SERVER_ACK", Payload: encAck})
			fmt.Println("[Channel] Session closed by client command.")
			return
		}

		ackText := fmt.Sprintf("Server successfully received and decrypted message #%d (%d bytes)", msgCount, len(plaintext))
		encAck, err := encryptAESGCM(sessionKey, []byte(ackText))
		if err != nil {
			log.Printf("Failed to encrypt acknowledgment: %v", err)
			continue
		}
		if err := sendPacket(conn, HandshakePacket{
			Type:    "SERVER_ACK",
			Payload: encAck,
		}); err != nil {
			log.Printf("Failed to send acknowledgment: %v", err)
			return
		}
		fmt.Printf("  -> Sent encrypted acknowledgment to client.\n")
	}
}

func generateCertificates() ([]byte, *rsa.PrivateKey, error) {
	caPrivKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}

	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Ukraine Trusted Root CA"},
			CommonName:   "Demo TLS Root CA",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caPrivKey.PublicKey, caPrivKey)
	if err != nil {
		return nil, nil, err
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile("ca.crt", caPEM, 0644); err != nil {
		return nil, nil, err
	}

	serverPrivKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, err
	}

	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject: pkix.Name{
			Organization: []string{"Secure Chat Server"},
			CommonName:   "localhost",
		},
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:   time.Now().Add(-1 * time.Hour),
		NotAfter:    time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caTemplate, &serverPrivKey.PublicKey, caPrivKey)
	if err != nil {
		return nil, nil, err
	}

	serverCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})
	return serverCertPEM, serverPrivKey, nil
}

func deriveSessionKey(clientRandom, serverRandom, premaster []byte) []byte {
	mac := hmac.New(sha256.New, premaster)
	mac.Write([]byte("tls-session-key"))
	mac.Write(clientRandom)
	mac.Write(serverRandom)
	return mac.Sum(nil)
}

func encryptAESGCM(key, plaintext []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func decryptAESGCM(key []byte, encodedCiphertext string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encodedCiphertext)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ciphertext := raw[:nonceSize], raw[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func sendPacket(conn net.Conn, pkt HandshakePacket) error {
	data, err := json.Marshal(pkt)
	if err != nil {
		return err
	}
	_, err = conn.Write(append(data, '\n'))
	return err
}

func readPacket(reader *bufio.Reader) (HandshakePacket, error) {
	line, err := reader.ReadBytes('\n')
	if err != nil {
		return HandshakePacket{}, err
	}
	var pkt HandshakePacket
	err = json.Unmarshal(line, &pkt)
	return pkt, err
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}