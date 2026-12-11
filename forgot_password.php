
<?php
session_start();

require_once __DIR__ . '/database.php';
require_once __DIR__ . '/smtp_mailer.php';

// Generate CSRF token
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$message = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {

    // Verify CSRF token
    $csrfToken = $_POST['csrf_token'] ?? '';

    if (
        !is_string($csrfToken) ||
        !hash_equals($_SESSION['csrf_token'], $csrfToken)
    ) {
        $message = "Invalid request. Please refresh the page and try again.";

    } else {

        $email = trim($_POST['email'] ?? '');

        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {

            $message = "Please enter a valid email address.";

        } else {

            // Find registered user
            $stmt = mysqli_prepare(
                $conn,
                "SELECT user_id, name, email
                 FROM users
                 WHERE email = ?
                 LIMIT 1"
            );

            mysqli_stmt_bind_param($stmt, "s", $email);
            mysqli_stmt_execute($stmt);

            $result = mysqli_stmt_get_result($stmt);
            $user = mysqli_fetch_assoc($result);

            mysqli_stmt_close($stmt);

            if ($user) {

                // Delete previous reset tokens
                $deleteStmt = mysqli_prepare(
                    $conn,
                    "DELETE FROM password_resets WHERE user_id = ?"
                );

                mysqli_stmt_bind_param(
                    $deleteStmt,
                    "i",
                    $user['user_id']
                );

                mysqli_stmt_execute($deleteStmt);
                mysqli_stmt_close($deleteStmt);

                // Generate secure random token
                $token = bin2hex(random_bytes(32));

                // Store only the token hash
                $tokenHash = hash('sha256', $token);

                // Token expires after 30 minutes
                $expiresAt = date(
                    'Y-m-d H:i:s',
                    time() + (30 * 60)
                );

                // Save reset token
                $insertStmt = mysqli_prepare(
                    $conn,
                    "INSERT INTO password_resets
                    (user_id, token_hash, expires_at)
                    VALUES (?, ?, ?)"
                );

                mysqli_stmt_bind_param(
                    $insertStmt,
                    "iss",
                    $user['user_id'],
                    $tokenHash,
                    $expiresAt
                );

                if (mysqli_stmt_execute($insertStmt)) {

                    // Create password reset link
                    $resetLink = 'http://localhost/edulibrary/reset_password.php?token='
                        . urlencode($token);

                    $subject = "EduLibrary Password Reset";

                    $safeName = htmlspecialchars(
                        $user['name'],
                        ENT_QUOTES,
                        'UTF-8'
                    );

                    $safeLink = htmlspecialchars(
                        $resetLink,
                        ENT_QUOTES,
                        'UTF-8'
                    );

                    $body = "
                    <html>
                    <body style='font-family:Arial,sans-serif;'>

                        <h2>EduLibrary Password Reset</h2>

                        <p>Hello {$safeName},</p>

                        <p>
                            We received a request to reset your
                            EduLibrary account password.
                        </p>

                        <p>
                            Click the button below to reset your password:
                        </p>

                        <p>
                            <a href='{$safeLink}'
                            style='background:#087f5b;
                            color:white;
                            padding:12px 20px;
                            text-decoration:none;
                            border-radius:5px;
                            display:inline-block;'>
                                Reset Password
                            </a>
                        </p>

                        <p>
                            This link expires in 30 minutes.
                        </p>

                        <p>
                            If you did not request this password reset,
                            please ignore this email.
                        </p>

                        <p>EduLibrary Team</p>

                    </body>
                    </html>
                    ";

                    // Send email
                    $emailSent = sendEduLibraryEmail(
                        $user['email'],
                        $subject,
                        $body
                    );

                    if (!$emailSent) {
                        // Do not reveal account details to the visitor.
                        // The token will expire automatically.
                    }
                }

                mysqli_stmt_close($insertStmt);
            }

            // Same response whether email exists or not
            $message = "If an account exists with that email address, a password reset link will be sent.";
        }
    }

    // Generate a new CSRF token
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
?>

<!DOCTYPE html>
<html lang="en">

<head>

    <meta charset="UTF-8">

    <meta name="viewport"
          content="width=device-width, initial-scale=1.0">

    <title>Forgot Password - EduLibrary</title>

    <style>

        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 20px;
            background: #f4f8f5;
            font-family: Arial, sans-serif;
        }

        .container {
            width: 100%;
            max-width: 420px;
            background: white;
            padding: 35px;
            border-radius: 14px;
            box-shadow: 0 5px 25px rgba(0,0,0,0.08);
        }

        h2 {
            text-align: center;
            color: #087f5b;
            margin-top: 0;
        }

        p {
            text-align: center;
            color: #666;
            line-height: 1.6;
        }

        label {
            display: block;
            margin-top: 20px;
            margin-bottom: 8px;
            font-weight: bold;
        }

        input {
            width: 100%;
            padding: 13px;
            border: 1px solid #ccc;
            border-radius: 7px;
            font-size: 15px;
        }

        button {
            width: 100%;
            margin-top: 20px;
            padding: 13px;
            border: none;
            border-radius: 7px;
            background: #087f5b;
            color: white;
            font-size: 16px;
            cursor: pointer;
        }

        button:hover {
            background: #066849;
        }

        .message {
            margin-top: 18px;
            padding: 12px;
            background: #e8f5e9;
            color: #087f5b;
            border-radius: 7px;
            font-size: 14px;
            line-height: 1.5;
        }

        .back {
            display: block;
            text-align: center;
            margin-top: 20px;
            color: #087f5b;
            text-decoration: none;
        }

    </style>

</head>

<body>

    <div class="container">

        <h2>Forgot Password?</h2>

        <p>
            Enter your registered email address.
            We will send you a password reset link.
        </p>

        <form method="POST">

            <input
                type="hidden"
                name="csrf_token"
                value="<?php echo htmlspecialchars(
                    $_SESSION['csrf_token'],
                    ENT_QUOTES,
                    'UTF-8'
                ); ?>"
            >

            <label for="email">Email Address</label>

            <input
                type="email"
                id="email"
                name="email"
                placeholder="Enter your registered email"
                maxlength="254"
                required
            >

            <button type="submit">
                Send Reset Link
            </button>

        </form>

        <?php if ($message !== ""): ?>

            <div class="message">
                <?php
                echo htmlspecialchars(
                    $message,
                    ENT_QUOTES,
                    'UTF-8'
                );
                ?>
            </div>

        <?php endif; ?>

        <a href="login.php" class="back">
            Back to Login
        </a>

    </div>

</body>

</html>
