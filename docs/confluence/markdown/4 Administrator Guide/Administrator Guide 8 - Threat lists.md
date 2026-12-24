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
| Something in a file that’s already signed | Nobody can download it any more, and administrators are told |

In a program or installer, Brigalow compares only full web addresses, such as `https://bad.example/file`. It can miss a domain or IP address on its own.

## 8.4 What to look at

| On the page | What it means | What to do |
|----|----|----|
| **Up to date** | The list loaded, and is checked for changes on time | Nothing |
| **Loading for the first time** | It hasn’t finished yet. Until it does, files can be signed without it, and their pages say so | Wait a few minutes |
| **Can’t update** | Brigalow is using its last copy | Read **What’s wrong** and follow SOP 16 |
| **Entries not used** | Some entries need several things to be true together, or are of a kind Brigalow doesn’t use | Nothing |
| **Signed files now on a threat list** | A list has named something in a file you’ve already signed | Follow SOP 17 straight away |

## 8.5 When a list is wrong

Lists sometimes name something everyone uses. Nobody can override a block, so your Azure operator adds that domain or address to the feed’s `ignore` setting. SOP 17 has the steps.

Comparing happens inside Brigalow. Nothing about your files is sent to whoever runs the list.
