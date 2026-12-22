<?php

declare(strict_types=1);

namespace SimpleSAML\Test\Module\ucomfa;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

use function dirname;
use function fclose;
use function file_put_contents;
use function getenv;
use function is_file;
use function mkdir;
use function proc_close;
use function proc_open;
use function rmdir;
use function stream_get_contents;
use function sys_get_temp_dir;
use function uniqid;
use function unlink;
use function var_export;

use const PHP_BINARY;

final class MigrateScriptTest extends TestCase
{
    private string $dir;


    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir() . '/ucomfa-migrate-' . uniqid();
        mkdir($this->dir);
        $config = ['database.dsn' => 'sqlite:' . $this->dir . '/db.sqlite', 'database.persistent' => false];
        file_put_contents($this->dir . '/config.php', '<?php $config = ' . var_export($config, true) . ';');
    }


    protected function tearDown(): void
    {
        foreach (['config.php', 'db.sqlite'] as $file) {
            if (is_file($this->dir . '/' . $file)) {
                unlink($this->dir . '/' . $file);
            }
        }
        rmdir($this->dir);
    }


    /**
     * @param list<string> $args
     */
    #[DataProvider('passwordArguments')]
    public function testPasswordInTheArgumentsIsRefused(array $args): void
    {
        [$exitCode, $stdout, $stderr] = $this->migrate(['--username=admin', ...$args]);

        $this->assertSame(1, $exitCode, $stdout);
        $this->assertStringContainsString('UCOMFA_DB_PASSWORD', $stderr);
        $this->assertStringNotContainsString('s3cret', $stdout . $stderr);
        $this->assertStringNotContainsString('Password for', $stdout);
        $this->assertFileDoesNotExist($this->dir . '/db.sqlite');
    }


    /**
     * @return array<string, array{list<string>}>
     */
    public static function passwordArguments(): array
    {
        return [
            '--password=' => [['--password=s3cret']],
            '--password' => [['--password', 's3cret']],
            '-p' => [['-ps3cret']],
        ];
    }


    public function testPasswordFromTheEnvironmentMigrates(): void
    {
        [$exitCode, $stdout, $stderr] = $this->migrate(['--username=admin'], ['UCOMFA_DB_PASSWORD' => 's3cret']);

        $this->assertSame(0, $exitCode, $stderr);
        $this->assertStringContainsString('Schema migrated', $stdout);
    }


    /**
     * @param list<string> $args
     * @param array<string, string> $env
     * @return array{int, string, string}
     */
    private function migrate(array $args, array $env = []): array
    {
        $process = proc_open(
            [PHP_BINARY, dirname(__DIR__, 2) . '/bin/migrate.php', ...$args],
            [['file', '/dev/null', 'r'], ['pipe', 'w'], ['pipe', 'w']],
            $pipes,
            null,
            $env + ['SIMPLESAMLPHP_CONFIG_DIR' => $this->dir] + getenv(),
        );
        $this->assertIsResource($process);
        $stdout = (string) stream_get_contents($pipes[1]);
        $stderr = (string) stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);

        return [proc_close($process), $stdout, $stderr];
    }
}
