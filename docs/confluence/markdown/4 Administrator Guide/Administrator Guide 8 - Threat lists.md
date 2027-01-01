# Administrator Guide 8 - Threat lists

Threat lists come from organisations that track attackers, such as a national cyber security centre or an industry sharing group. Brigalow compares every upload with the lists you choose. It works with any feed that supports TAXII 2.1.

![How threat lists are used](images/threat-flow.png)

*Figure 1. How threat lists are used*

![The Threat lists page](images/threats.png)

*Figure 2. The Threat lists page*

## 8.1 Two kinds of list

| Kind | What’s in it | What Brigalow does with it |
|----|----|----|
| **Indicators** | Harmful files, and addresses attackers use | Compares every upload with it. A match blocks the file, or sends it to a reviewer |
| **Techniques** | MITRE ATT&CK, a public list of how attackers work | Explains findings, with a link to read more. It never blocks anything |

Connect at least one list of indicators. With only ATT&CK, each file’s page says that addresses weren’t compared.

## 8.2 What a file’s page says

| It says | What it means |
|----|----|
| **No known indicators of compromise found** | Everything was compared, and nothing matched |
| **Indicators of compromise found** | Something matched. The page says what, and on which list |
| **No malware found, but addresses weren’t compared** | No list of indicators was available |

![Something found. The page says what, and on which list](images/indicators-found.png)

*Figure 3. Something found. The page says what, and on which list*

## 8.3 What happens to a match

| Brigalow finds | Result |
|----|----|
| The file itself is listed | Blocked |
| A listed domain, address or link in the file | Blocked, or sent to a reviewer if you choose that |
| A name under a listed domain | Sent to a reviewer |
| Something in a file that’s already signed | Nobody can download it any more. Administrators are told, and so are its owner and whoever uploaded or downloaded it |

In a program or installer, Brigalow compares only full web addresses, such as `https://bad.example/file`. It can miss a domain or IP address on its own.

## 8.4 What to look at

| On the page | What it means | What to do |
|----|----|----|
| A time under **Last updated** | The list loaded, and is checked for changes | Nothing |
| **Loading for the first time** | It hasn’t finished yet. Until it does, files can be signed without it, and their pages say so | Wait a few minutes |
| A red box that says a list **can’t update** | Brigalow is using its last copy | Read **What’s wrong** and follow SOP 16 |
| **Signed files now on a threat list** | A list has named something in a file you’ve already signed | Follow SOP 17 straight away |
| **… has taken an entry out** | A list has withdrawn something it named before. The signed files it blocked stay blocked | Find out whether it was a mistake, then decide here (SOP 17) |

## 8.5 When a list is wrong

Lists sometimes name something everyone uses. What to do depends on whether the list has noticed:

- **It has taken the entry out again.** New files are fine from then on. Signed files that it blocked stay blocked until an administrator decides, because an entry can also go when an attacker stops using an address. The **Threat lists** page has a box for each one, with a button.
- **It still has the entry.** Nobody can override that on the site. Your Azure operator adds the domain or address to the feed’s `ignore` setting.

SOP 17 has the steps for both.

![An entry that a list has taken out](images/taken-out.png)

*Figure 4. An entry that a list has taken out*

Comparing happens inside Brigalow. Nothing about your files is sent to whoever runs the list.
