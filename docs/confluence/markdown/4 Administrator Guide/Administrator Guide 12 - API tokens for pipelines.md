# Administrator Guide 12 - API tokens for pipelines

A build pipeline can upload files with an API token instead of a person’s sign-in. They go through the same checks. Risky scripts still wait for a reviewer, and so does every Office file, program and installer.

A token can upload the same types of file as the person who made it. For a program or installer, the pipeline also has to say where it came from. The *User Guide* shows how.

## 12.1 Create one

1.  Open a working session (*Azure Deployment Guide*, section 12), signed in as an administrator.

2.  Create the token. This one lasts 30 days, which is the longest allowed. Use the ID of your **automatic** policy, which was in the answer when you created it:

    ``` bash
    api "$B/v1/orgs/$ORG/tokens" --data "{\"project\":\"$PROJECT\",\"policy\":\"<policy ID>\",\"expires_at\":$(( $(date +%s) + 2591000 ))}"
    ```

3.  Copy `token` from the answer straight into your build system’s secret store. Brigalow can’t show it again.

4.  Keep `id` somewhere. You need it to turn the token off.

## 12.2 Turn one off

``` bash
api "$B/v1/orgs/$ORG/tokens/<id>" --request DELETE
```

Blocking the person who made a token also turns it off.
