# User Guide 6 - Run a signed script on Windows

![Running a signed script](images/guide-windows.png)

*Figure 1. Running a signed script*

## 6.1 Check the signature

1.  On the script’s page in Brigalow, choose **Download signed script**.

2.  In File Explorer, open the folder you saved it to. Type `powershell` in the address bar and press **Enter**.

3.  Type this, with your script’s name, and press **Enter**:

    ``` powershell
    Get-AuthenticodeSignature ".\Your Script.ps1"
    ```

4.  Look under **Status**.

| Windows says | What it means | What to do |
|----|----|----|
| `Valid` | The signature is good | Run it |
| `HashMismatch` | Something changed after it was signed | Download it from Brigalow again. To change it, edit your original and upload that |
| `NotSigned` | This is the original, not the signed copy | Download the signed copy |
| `UnknownError` | Usually, this computer doesn’t trust your organisation’s certificate yet | Ask your IT team to set it up |

## 6.2 Run the script

Type this, with your script’s name, and press **Enter**:

``` powershell
& ".\Your Script.ps1"
```

For a module, which ends in `.psm1`, use this instead:

``` powershell
Import-Module ".\Your Module.psm1"
```

A signature doesn’t give you any extra rights. If the script needs an administrator, one still has to run it.

If Windows asks whether to trust the publisher, check that the name is your organisation’s before you agree. If you aren’t sure, ask your IT team.

> **Danger:** If Windows says “running scripts is disabled on this system” or “is not digitally signed”, don’t change the setting yourself. Check that you’re using the signed copy, then ask your IT team.

## 6.3 What breaks a signature

- Editing the script, even one space
- Copying the text into a new file
- Tools that change line endings or tidy up code, including some source control settings

If you keep signed scripts in Git, add this line to a file called `.gitattributes` in the repository, so Git leaves them alone:

```text
*.ps1 -text
```
