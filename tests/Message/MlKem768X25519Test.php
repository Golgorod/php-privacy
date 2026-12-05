<?php declare(strict_types=1);

namespace OpenPGP\Tests\Message;

use OpenPGP\Enum\{KeyAlgorithm, SymmetricAlgorithm};
use OpenPGP\Packet\PublicKeyEncryptedSessionKey;
use OpenPGP\Packet\Key\{
    MlKem768X25519PublicKeyMaterial,
    MlKem768X25519SecretKeyMaterial,
    MlKem768X25519SessionKeyCryptor,
};
use OpenPGP\OpenPGP;
use OpenPGP\Tests\OpenPGPTestCase;

/**
 * Testcase class for ML-KEM-768+X25519 (RFC 9980).
 *
 * The keys and messages are the test vectors of RFC 9980, appendix A.2
 * (v4 key, PKESK v3 with SEIPD v1 and v2) and appendix A.3 (v6 key).
 */
class MlKem768X25519Test extends OpenPGPTestCase
{
    const V4_SUBKEY_FINGERPRINT = "e51dbfea51936988b5428fffa4f95f985ed61a51";
    const V6_SUBKEY_FINGERPRINT = "dafe0eebb2675ecfcdc20a23fe89ca5d12e83f527dfa354b6dcf662131a48b9d";
    const LITERAL_DATA = "Testing\n";

    private static function data(string $name): string
    {
        return file_get_contents("tests/Data/MlKem768X25519{$name}.asc");
    }

    private function requireSupport(): void
    {
        if (!MlKem768X25519SessionKeyCryptor::isSupported()) {
            $this->markTestSkipped("ext/sodium has no ML-KEM-768 functions.");
        }
    }

    public function testReadV4Key(): void
    {
        $privateKey = OpenPGP::readPrivateKey(self::data("V4PrivateKey"));
        $subkey = $privateKey->getSubkeys()[0];
        $this->assertSame(KeyAlgorithm::MlKem768X25519, $subkey->getKeyAlgorithm());
        $this->assertSame(4, $subkey->getVersion());
        $this->assertSame(self::V4_SUBKEY_FINGERPRINT, $subkey->getFingerprint(true));

        $material = $subkey->getKeyPacket()->getKeyMaterial();
        $this->assertInstanceOf(MlKem768X25519SecretKeyMaterial::class, $material);
        $this->assertSame(96, strlen($material->toBytes()));
        $this->assertInstanceOf(
            MlKem768X25519PublicKeyMaterial::class,
            $material->getPublicMaterial(),
        );
        $this->assertSame(1216, strlen($material->getPublicMaterial()->toBytes()));
        $this->assertSame(
            MlKem768X25519SessionKeyCryptor::isSupported(),
            $subkey->isEncryptionKey(),
        );

        $publicKey = OpenPGP::readPublicKey($privateKey->toPublic()->armor());
        $this->assertSame(
            self::V4_SUBKEY_FINGERPRINT,
            $publicKey->getSubkeys()[0]->getFingerprint(true),
        );
    }

    public function testReadV6Key(): void
    {
        $privateKey = OpenPGP::readPrivateKey(self::data("V6PrivateKey"));
        $subkey = $privateKey->getSubkeys()[0];
        $this->assertSame(KeyAlgorithm::MlKem768X25519, $subkey->getKeyAlgorithm());
        $this->assertSame(6, $subkey->getVersion());
        $this->assertSame(self::V6_SUBKEY_FINGERPRINT, $subkey->getFingerprint(true));
    }

    public function testDecryptV4SeipdV1Message(): void
    {
        $this->requireSupport();
        $message = OpenPGP::decryptMessage(
            self::data("V4MessageSeipdV1"),
            [OpenPGP::readPrivateKey(self::data("V4PrivateKey"))],
        );
        $this->assertSame(self::LITERAL_DATA, $message->getLiteralData()->getData());
    }

    public function testDecryptV4SeipdV2Message(): void
    {
        $this->requireSupport();
        $message = OpenPGP::decryptMessage(
            self::data("V4MessageSeipdV2"),
            [OpenPGP::readPrivateKey(self::data("V4PrivateKey"))],
        );
        $this->assertSame(self::LITERAL_DATA, $message->getLiteralData()->getData());
    }

    public function testDecryptV6Message(): void
    {
        $this->requireSupport();
        $message = OpenPGP::decryptMessage(
            self::data("V6Message"),
            [OpenPGP::readPrivateKey(self::data("V6PrivateKey"))],
        );
        $this->assertSame(self::LITERAL_DATA, $message->getLiteralData()->getData());
    }

    public function testEncryptDecrypt(): void
    {
        $this->requireSupport();
        foreach (["V4PrivateKey", "V6PrivateKey"] as $name) {
            $privateKey = OpenPGP::readPrivateKey(self::data($name));
            $literalData = $this->faker->sentence(10);
            $encrypted = OpenPGP::encrypt(
                OpenPGP::createLiteralMessage($literalData),
                [$privateKey->toPublic()],
            );
            $pkesk = $encrypted->getPacketList()
                ->whereType(PublicKeyEncryptedSessionKey::class)[0];
            $this->assertSame(KeyAlgorithm::MlKem768X25519, $pkesk->getKeyAlgorithm());

            $decrypted = OpenPGP::decryptMessage($encrypted->armor(), [$privateKey]);
            $this->assertSame($literalData, $decrypted->getLiteralData()->getData());
        }
    }

    public function testTamperedCipherTextIsRejected(): void
    {
        $this->requireSupport();
        $privateKey = OpenPGP::readPrivateKey(self::data("V4PrivateKey"));
        $keyPacket = $privateKey->getSubkeys()[0]->getKeyPacket();
        $sessionKey = random_bytes(32);
        $cryptor = MlKem768X25519SessionKeyCryptor::encryptSessionKey(
            $sessionKey,
            $keyPacket->getKeyMaterial()->getPublicMaterial(),
            SymmetricAlgorithm::Aes256,
        );
        $bytes = $cryptor->toBytes();
        $this->assertSame(
            $sessionKey,
            MlKem768X25519SessionKeyCryptor::fromBytes($bytes, true)
                ->decryptSessionKey($keyPacket),
        );

        // one bit in the X25519 ciphertext, one in the ML-KEM-768 ciphertext
        foreach ([0, 32 + 500] as $offset) {
            $tampered = $bytes;
            $tampered[$offset] = chr(ord($tampered[$offset]) ^ 1);
            try {
                MlKem768X25519SessionKeyCryptor::fromBytes($tampered, true)
                    ->decryptSessionKey($keyPacket);
                $this->fail("Tampered ciphertext at {$offset} was accepted.");
            } catch (\UnexpectedValueException | \RuntimeException $e) {
                $this->assertNotSame("", $e->getMessage());
            }
        }
    }

    public function testSessionKeyLengthMustMatchSymmetric(): void
    {
        $this->requireSupport();
        $privateKey = OpenPGP::readPrivateKey(self::data("V4PrivateKey"));
        $keyPacket = $privateKey->getSubkeys()[0]->getKeyPacket();
        $cryptor = MlKem768X25519SessionKeyCryptor::encryptSessionKey(
            random_bytes(32),
            $keyPacket->getKeyMaterial()->getPublicMaterial(),
            SymmetricAlgorithm::Aes256,
        );
        // the symmetric algorithm octet says AES-128, the key has 32 octets
        $bytes = $cryptor->toBytes();
        $offset = 32 + MlKem768X25519SessionKeyCryptor::MLKEM_CIPHERTEXT_SIZE + 1;
        $bytes[$offset] = chr(SymmetricAlgorithm::Aes128->value);
        $this->expectException(\LengthException::class);
        MlKem768X25519SessionKeyCryptor::fromBytes($bytes, true)
            ->decryptSessionKey($keyPacket);
    }

    public function testUnsupportedSubkeyIsSkipped(): void
    {
        if (MlKem768X25519SessionKeyCryptor::isSupported()) {
            $this->markTestSkipped("ext/sodium has ML-KEM-768 functions.");
        }
        $privateKey = OpenPGP::readPrivateKey(self::data("V4PrivateKey"));
        $this->assertFalse($privateKey->getSubkeys()[0]->isEncryptionKey());
        $this->expectException(\RuntimeException::class);
        OpenPGP::encrypt(
            OpenPGP::createLiteralMessage(self::LITERAL_DATA),
            [$privateKey->toPublic()],
        );
    }
}
