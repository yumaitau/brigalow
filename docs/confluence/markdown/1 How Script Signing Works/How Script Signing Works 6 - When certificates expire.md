# How Script Signing Works 6 - When certificates expire

Certificates last for a set time, often a year. What happens to files you’ve already signed depends on whether they have a timestamp.

![What a timestamp changes](images/sign-expiry.png)

*Figure 1. What a timestamp changes*

Without a timestamp, every signature stops being valid on the day the certificate expires, and each file has to be signed again. With one, they keep working.

We recommend timestamps for files you’ll keep using. There’s one thing to weigh up: the timestamp service is outside your organisation, and possibly outside Australia. It receives a fingerprint of the signature, never the file.
