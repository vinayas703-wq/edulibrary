
<?php

require_once 'C:/xampp/private/smtp_config.php';

// Read SMTP server response
function smtpRead($socket)
{
    $response = '';

    while (($line = fgets($socket, 515)) !== false) {
        $response .= $line;

        // SMTP multiline responses end with a space after code
        if (isset($line[3]) && $line[3] === ' ') {
            break;
        }
    }

    return $response;
}

// Send SMTP command and check response
function smtpCommand($socket, $command, $expectedCode)
{
    fwrite($socket, $command . "\r\n");

    $response = smtpRead($socket);

    if (substr($response, 0, 3) !== (string)$expectedCode) {
        throw new Exception("SMTP error: " . trim($response));
    }

    return $response;
}

// Send EduLibrary email
function sendEduLibraryEmail($to, $subject, $message)
{
    $socket = null;

    try {

        // Clean recipient address
        $to = trim((string)$to);

        // Validate recipient email
        if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
            throw new Exception("Invalid recipient email format.");
        }

        // Validate sender email
        if (!filter_var(MAIL_FROM, FILTER_VALIDATE_EMAIL)) {
            throw new Exception("Invalid sender email format.");
        }

        // Prevent header injection
        if (preg_match('/[\r\n]/', $to . $subject)) {
            throw new Exception("Invalid email header.");
        }

        // Connect to Gmail SMTP
        $socket = stream_socket_client(
            'tcp://' . SMTP_HOST . ':' . SMTP_PORT,
            $errno,
            $errstr,
            20
        );

        if (!$socket) {
            throw new Exception(
                "SMTP connection failed: " . $errstr
            );
        }

        stream_set_timeout($socket, 20);

        smtpRead($socket);

        // Identify client
        smtpCommand($socket, 'EHLO localhost', 250);

        // Enable TLS
        smtpCommand($socket, 'STARTTLS', 220);

        $tls = stream_socket_enable_crypto(
            $socket,
            true,
            STREAM_CRYPTO_METHOD_TLS_CLIENT
        );

        if ($tls !== true) {
            throw new Exception("TLS connection failed.");
        }

        smtpCommand($socket, 'EHLO localhost', 250);

        // Gmail authentication
        smtpCommand($socket, 'AUTH LOGIN', 334);

        smtpCommand(
            $socket,
            base64_encode(SMTP_USERNAME),
            334
        );

        smtpCommand(
            $socket,
            base64_encode(SMTP_PASSWORD),
            235
        );

        // Set sender
        smtpCommand(
            $socket,
            'MAIL FROM:<' . MAIL_FROM . '>',
            250
        );

        // Set recipient
        smtpCommand(
            $socket,
            'RCPT TO:<' . $to . '>',
            250
        );

        // Start email content
        smtpCommand($socket, 'DATA', 354);

        // Clean subject
        $subject = str_replace(
            ["\r", "\n"],
            '',
            $subject
        );

        // Email headers
        $headers = [
            'From: ' . MAIL_FROM_NAME . ' <' . MAIL_FROM . '>',
            'To: ' . $to,
            'Subject: ' . $subject,
            'MIME-Version: 1.0',
            'Content-Type: text/html; charset=UTF-8',
            'Content-Transfer-Encoding: 8bit'
        ];

        // Prepare email body
        $message = str_replace(
            ["\r\n", "\r"],
            "\n",
            $message
        );

        $message = str_replace(
            "\n",
            "\r\n",
            $message
        );

        $emailContent = implode("\r\n", $headers)
            . "\r\n\r\n"
            . $message;

        // SMTP dot escaping
        $emailContent = preg_replace(
            '/(^|\r\n)\./',
            '$1..',
            $emailContent
        );

        // Send email content
        fwrite(
            $socket,
            $emailContent . "\r\n.\r\n"
        );

        $response = smtpRead($socket);

        if (substr($response, 0, 3) !== '250') {
            throw new Exception(
                "Email delivery failed: " . trim($response)
            );
        }

        // Close SMTP connection
        smtpCommand($socket, 'QUIT', 221);

        fclose($socket);
        $socket = null;

        return true;

    } catch (Throwable $e) {

        // Save error outside public website folder
        file_put_contents(
            'C:/xampp/private/smtp_debug.log',
            date('Y-m-d H:i:s') .
            " - " . $e->getMessage() .
            PHP_EOL,
            FILE_APPEND
        );

        if (is_resource($socket)) {
            fclose($socket);
        }

        return false;
    }
}

?>
