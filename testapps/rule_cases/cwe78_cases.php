<?php
// Cases for rules/php/cwe78.yml.
use Symfony\Component\Process\Process;

function cases(string $file, string $host)
{
    // ruleid: autosp.cwe78.php-shell-command-from-input
    exec("convert $file out.png");
    // ruleid: autosp.cwe78.php-shell-command-from-input
    shell_exec('ping ' . $host);
    // ruleid: autosp.cwe78.php-shell-command-from-input
    system('ls ' . escapeshellcmd($file));
    // ruleid: autosp.cwe78.php-shell-command-from-input
    passthru("cat '$file'");
    // ruleid: autosp.cwe78.php-shell-command-from-input
    popen("cat $file", 'r');
    // ruleid: autosp.cwe78.php-shell-command-from-input
    proc_open("cat $file", [], $pipes);
    // ruleid: autosp.cwe78.php-shell-command-from-input
    `cat $file`;
    // ruleid: autosp.cwe78.php-shell-command-from-input
    Process::fromShellCommandline("cat $file");
    // ok: autosp.cwe78.php-shell-command-from-input
    exec('convert -- ' . escapeshellarg($file) . ' out.png');
    // ok: autosp.cwe78.php-shell-command-from-input
    proc_open(['cat', '--', $file], [], $pipes);
    // ok: autosp.cwe78.php-shell-command-from-input
    new Process(['cat', '--', $file]);
}
