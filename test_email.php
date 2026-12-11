<?php

require_once 'smtp_mailer.php';

$to = 'vinayas872@gmail.com';

$subject = 'EduLibrary Email Test';

$message = "Hello!\n\nThis is a test email from EduLibrary.";

if (sendEduLibraryEmail($to, $subject, $message)) {
    echo "Test email sent successfully!";
} else {
    echo "Email sending failed. Check the PHP error log.";
}

?>