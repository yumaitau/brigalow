# User Guide 6 - Run a signed script on Windows

![Running a signed script](images/guide-windows.png)

*Figure 1. Running a signed script*

## 6.1 Check the signature

1.  On the script’s page in Brigalow, choose **Download signed script**.

2.  In File Explorer, open the folder you saved it to. Type `powershell` in the address bar and press **Enter**.

    ![Type powershell where the folder’s name was](images/group-policy-explorer-type-powershell.png)

    *Figure 2. Type powershell where the folder’s name was*

3.  Type this, with your script’s name, and press **Enter**:

    ``` powershell
    Get-AuthenticodeSignature ".\Your Script.ps1"
    ```

4.  Look under **Status**.

    ![Windows says this script’s signature is valid](images/group-policy-check-valid.png)

    *Figure 3. Windows says this script’s signature is valid*

| Windows says | What it means | What to do |
|----|----|----|
| `Valid` | The signature is good | Run it |
| `HashMismatch` | Something changed after it was signed | Download it from Brigalow again. To change it, edit your original and upload that |
| `NotSigned` | This is the original, or a signed copy that was changed or saved again | Download the signed copy, and don’t save it from an editor |
| `UnknownError` | Usually, this computer doesn’t trust your organisation’s certificate yet | Ask your IT team to set it up |
| `NotTrusted` | Your organisation has stopped trusting the certificate that signed it | Don’t run it. Ask your IT team for a newly signed copy |

## 6.2 Run the script

Type this, with your script’s name, and press **Enter**:

``` powershell
& ".\Your Script.ps1"
```

For a module, which ends in `.psm1`, use this instead:

``` powershell
Import-Module ".\Your Module.psm1"
```

![A signed script, checked and then run](images/group-policy-check-and-run.png)

*Figure 4. A signed script, checked and then run*

A signature doesn’t give you any extra rights. If the script needs an administrator, one still has to run it.

If Windows asks whether to trust the publisher, check that the name is your organisation’s before you agree. To run it this once, type **R** and press **Enter**. If you aren’t sure, just press **Enter** to say no, and ask your IT team. Don’t choose **A** or **V**, because they also change what happens next time.

![Windows asks about a publisher that this computer hasn’t been told to trust](images/group-policy-publisher-question.png)

*Figure 5. Windows asks about a publisher that this computer hasn’t been told to trust*

Our pictures of Windows show the test certificate we used, *Yuma IT Script Signing (test)*. You’ll see your own organisation’s name there.

If PowerShell 7.7 says “AuthorizationManager check failed”, the script isn’t the problem. Use Windows PowerShell or PowerShell 7.6.

> **Danger:** Don’t change the setting yourself.
>
> - **“Is not digitally signed”:** this isn’t the signed copy, or something saved it again. Download the signed copy and try that.
> - **“Running scripts is disabled on this system”:** the script isn’t the problem. This computer doesn’t run any scripts, so ask your IT team.
>
> If it still won’t run, send your IT team the whole message, the computer’s name and what **Status** said. The *Administrator Guide*, guide 14, has the steps for them.

![Windows refuses a script that changed after it was signed, and one that was never signed](images/group-policy-check-broken.png)

*Figure 6. Windows refuses a script that changed after it was signed, and one that was never signed*

## 6.3 What breaks a signature

- Editing the script, even one space
- Adding anything below the signature, even a blank line
- Saving it in Notepad or Visual Studio Code, if the script has Mac or Linux line endings. This happens even if you change nothing
- Copying the text into a new file, or sending it as text in an email or a chat. Send the file itself, in a `.zip`, or better, a link to its page in Brigalow
- Tools that change line endings or tidy up code
- Git, unless you set it up as shown below

Changing the file’s name is fine.

![The same signed script, untouched and after saving it in two editors](images/downloads-and-changes-saved-in-editors.png)

*Figure 7. The same signed script, untouched and after saving it in two editors*

Git can change the line endings in any script, whichever kind it has. Before you add signed scripts, put these lines in a file called `.gitattributes` in the repository:

```text
*.ps1 -text
*.psm1 -text
*.psd1 -text
*.ps1xml -text
```
