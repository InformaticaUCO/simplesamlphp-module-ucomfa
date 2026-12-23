<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use InvalidArgumentException;
use SimpleSAML\Configuration;
use SimpleSAML\Error\ConfigurationError;
use SimpleSAML\Module\ucomfa\MfaConfig;

use function base64_encode;
use function bin2hex;

final class MfaConfigTest extends MfaTestCase
{
    public function testLoadsFromConfigurationWithDefaults(): void
    {
        $rawKey = '0123456789abcdef0123456789abcdef';
        $cfg = Configuration::loadFromArray([
            'organization' => 'Example University',
            'rp_id' => 'idp.example.org',
            'encryption_key' => 'base64:' . base64_encode($rawKey),
            'enforcement' => [
                'mode' => 'required',
                'required_attributes' => ['eduPersonAffiliation' => ['staff']],
                'honor_refeds_mfa' => true,
            ],
            'admin' => [
                'auth_source' => 'default-sp',
                'allowed_uids' => ['alice'],
                'allowed_entitlements' => ['urn:mace:example.org:entitlement:mfa:admin'],
            ],
        ], '[ARRAY]');

        $mfa = MfaConfig::fromConfiguration($cfg);

        $this->assertSame('Example University', $mfa->organization);
        $this->assertSame('idp.example.org', $mfa->rpId);
        $this->assertSame($rawKey, $mfa->decodeEncryptionKey());
        $this->assertSame(MfaConfig::MODE_REQUIRED, $mfa->enforcementMode);
        $this->assertTrue($mfa->matchesRequiredAttributes(['eduPersonAffiliation' => ['student', 'staff']]));
        $this->assertFalse($mfa->matchesRequiredAttributes(['eduPersonAffiliation' => ['student']]));
        $this->assertTrue($mfa->isAdminAuthorized('alice', []));
        $this->assertTrue(
            $mfa->isAdminAuthorized(
                'other',
                ['eduPersonEntitlement' => ['urn:mace:example.org:entitlement:mfa:admin']],
            ),
        );
        $this->assertFalse($mfa->isAdminAuthorized('other', ['eduPersonEntitlement' => ['other']]));
    }


    public function testDecodesHexKeysButNotRaw32CharacterStrings(): void
    {
        $raw = '0123456789abcdef0123456789abcdef';
        $hexConfig = new MfaConfig(encryptionKey: bin2hex($raw));
        $rawConfig = new MfaConfig(encryptionKey: $raw);

        $this->assertSame($raw, $hexConfig->decodeEncryptionKey());
        // A typed passphrase has far less than 256 bits of entropy
        $this->expectException(ConfigurationError::class);
        $rawConfig->decodeEncryptionKey();
    }


    public function testRejectsInvalidEncryptionKey(): void
    {
        $config = new MfaConfig(encryptionKey: 'too-short');
        $this->expectException(ConfigurationError::class);
        $config->decodeEncryptionKey();
    }


    public function testRejectsInvalidEnforcementMode(): void
    {
        $this->expectException(InvalidArgumentException::class);
        new MfaConfig(enforcementMode: 'invalid-mode');
    }
}
