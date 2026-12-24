# Test Evidence 5 - What Windows did with programs and installers

## 5.1 Programs

|                              | Without App Control | With App Control |
|------------------------------|---------------------|------------------|
| Signed                       | Ran                 | Ran              |
| Unsigned                     | **Ran**             | Blocked          |
| Signed, with one bit changed | **Ran**             | Blocked          |

**Windows doesn’t check a program’s signature by itself.** Without App Control, the unsigned program opened with no warning at all.

![App Control blocks the unsigned program](images/windows-lab-app-control-stops-unsigned.png)

*Figure 1. App Control blocks the unsigned program*

Windows also recorded each one it blocked, as event 3077 in the *CodeIntegrity* log.

![The signed copy names its publisher](images/windows-lab-digital-signatures.png)

*Figure 2. The signed copy names its publisher*

## 5.2 Installers

Priya ran these as an administrator, with App Control on.

|  | Result |
|----|----|
| Signed | Installed. Its set-up step ran, and the program inside was trusted too |
| Unsigned | Refused, error 1625 |
| Signed, with one byte changed | Refused, error 1625 |

![Windows refuses the unsigned installer, even for an administrator](images/windows-lab-installer-refused.png)

*Figure 3. Windows refuses the unsigned installer, even for an administrator*

![Windows names the publisher and the signed installer](images/windows-lab-installer-prompt.png)

*Figure 4. Windows names the publisher and the signed installer*
