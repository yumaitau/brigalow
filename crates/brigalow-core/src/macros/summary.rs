//! Says in a few plain words what the code in an Office file can do, for somebody who can't read VBA. It describes and
//! never judges: nothing here decides anything, and the findings don't know that it exists.
//!
//! It's stricter than the findings. They point at a word wherever it is, because a reviewer can look. This only says that
//! code does something if it's written as a call. Whatever a finding points at, and this can't confirm, is listed as not
//! known, and never as not found.
use super::{
    lines, review, starts_by_formula, tokens, Gap, Line, Token, AUTORUN, DRAWN, INJECTION,
};
use crate::text::disguises;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::LazyLock,
};

/// What this is, for the page and the API alike.
pub const ABOUT: &str = "Fixed rules read the code to make this list. They never run it, and they don\u{2019}t decide anything. \u{201c}It can\u{201d} means the code has something that does it, not that it will. You still need to read the code.";
/// Said when nothing was recognised, so that an empty list isn't taken for good news.
pub const NOTHING: &str =
    "The rules didn\u{2019}t recognise anything. That doesn\u{2019}t mean the code does nothing.";
/// Goes after the list of what no rule recognised. People shouldn't take it for an all-clear.
pub const LOOK: &str = "The rules only know the usual ways to do these, so look for them yourself as you read the code.";
/// Why there's no such list for a file. It would only be true of the code that can be read.
const HIDDEN: &str = "There\u{2019}s no list for this file, because the code hides some of what it does. It could do anything that isn\u{2019}t listed above.";
const STRANGE: &str = "There\u{2019}s no list for this file, because the code uses something that the rules don\u{2019}t know. It could do anything that isn\u{2019}t listed above.";
/// What no rule here can know.
pub const UNSEEN: [&str; 5] = [
    "Code that\u{2019}s put together while it runs",
    "What libraries, add-ins and other programs do when this code uses them",
    "Code in other files that it opens",
    "Anything that depends on what\u{2019}s in the cells or the document, or what somebody types",
    "What happens when somebody presses a button, or when a cell uses one of its functions",
];
/// How many different things one list can have, and how many places each of them shows.
const MOST: usize = 30;
const PLACES: usize = 5;
/// How far to read for the end of one statement. VBA's own limit is far lower, and a file made to be slow has no end.
const LONGEST: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Said {
    pub says: String,
    /// Where, as line numbers in the listing. The same ones as in findings.
    pub lines: Vec<u32>,
    /// How many more places there are.
    pub more: usize,
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Summary {
    /// Why the rest may be incomplete. It goes first.
    pub hides: Vec<Said>,
    pub can: Vec<Said>,
    pub unsure: Vec<Said>,
    /// What the rules look for and didn't recognise. The code could still do it. Empty if that can't be said.
    pub absent: Vec<&'static str>,
    /// Why there's no such list, if there isn't.
    pub left_out: Option<&'static str>,
}

/// What the rules look for, in the order that people read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Ability {
    Itself,
    Programs,
    Internet,
    Email,
    Open,
    Change,
    Delete,
    Settings,
    Office,
    Data,
    Code,
    Keys,
}
use Ability::*;
const ALL: [Ability; 12] = [
    Itself, Programs, Internet, Email, Open, Change, Delete, Settings, Office, Data, Code, Keys,
];
impl Ability {
    fn phrase(self) -> &'static str {
        match self {
            Itself => "running by itself",
            Programs => "starting programs",
            Internet => "connecting to the internet or another computer",
            Email => "sending email",
            Open => "opening or reading other files",
            Change => "creating, saving or copying files",
            Delete => "deleting files",
            Settings => "changing settings in Windows or turning Office\u{2019}s warnings off",
            Office => "using another Office program",
            Data => "getting data from a database or from outside the file",
            Code => "changing macro code",
            Keys => "pressing keys as if somebody were typing",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Goes {
    Can,
    Unsure,
    Hides,
}
/// How a name has to be used before it counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum How {
    /// One of VBA's own statements, such as Kill.
    Statement,
    /// One of VBA's own functions, such as Shell, which can be anywhere in a line.
    Function,
    /// Something an object does: x.SaveAs. In the object's own module it can stand alone. "a.b" only counts after "a".
    Method,
    /// x.DisplayAlerts = False
    Assigned,
    /// Any use, because only one thing has this name.
    Word,
    /// A program or library, in CreateObject, GetObject or New.
    Object,
    /// A function that Declare fetches from Windows.
    Windows,
}
struct Sign {
    goes: Goes,
    about: &'static [Ability],
    how: How,
    says: &'static str,
    names: &'static [&'static str],
}
const fn sign(
    goes: Goes,
    about: &'static [Ability],
    how: How,
    says: &'static str,
    names: &'static [&'static str],
) -> Sign {
    Sign {
        goes,
        about,
        how,
        says,
        names,
    }
}
const STARTS: &str = "Start another program";
const PART: &str = "Use a part of Windows that can start programs";
const WEB: &str = "Connect to the internet, or to another computer";
const READS: &str = "Open or read other files";
const SAVES: &str = "Create, save or copy files";
const EITHER: &str = "Read or change files";
const DELETES: &str = "Delete files or folders";
const OFFICE: &str = "Use another Office program, or another copy of this one";
const OUTLOOK: &str = "Use Outlook, which can send email";
const REGISTRY: &str = "Change settings in Windows";
const OUTSIDE: &str = "Get data from outside this file";
const WMI: &str = "Use WMI, which can start programs and change Windows";

/// Every name that the rules know. What the page says they looked for comes from `about`, so the two can't drift apart.
const SIGNS: &[Sign] = &[
    sign(Goes::Can, &[Programs], How::Function, STARTS, &["shell"]),
    sign(
        Goes::Can,
        &[Programs],
        How::Method,
        STARTS,
        &["shellexecute"],
    ),
    sign(
        Goes::Can,
        &[Programs],
        How::Windows,
        STARTS,
        &[
            "shellexecute",
            "shellexecuteex",
            "createprocess",
            "createprocessasuser",
            "winexec",
        ],
    ),
    sign(
        Goes::Can,
        &[Programs],
        How::Windows,
        "Use Windows functions for putting code into memory",
        &INJECTION,
    ),
    sign(
        Goes::Can,
        &[Programs, Settings],
        How::Object,
        "Use a part of Windows that can start programs and change settings",
        &["wscript.shell", "iwshruntimelibrary.wshshell", "wshshell"],
    ),
    sign(
        Goes::Can,
        &[Programs],
        How::Object,
        PART,
        &["shell.application", "shell32.shell", "schedule.service"],
    ),
    sign(
        Goes::Can,
        &[Programs, Settings],
        How::Object,
        WMI,
        &["wbemscripting.swbemlocator", "swbemlocator"],
    ),
    sign(
        Goes::Unsure,
        &[Programs],
        How::Method,
        "Runs something, and the rules can\u{2019}t tell what",
        &["run", "exec"],
    ),
    sign(
        Goes::Can,
        &[Internet],
        How::Object,
        WEB,
        &[
            "msxml2.xmlhttp",
            "msxml2.serverxmlhttp",
            "microsoft.xmlhttp",
            "winhttp.winhttprequest",
            "internetexplorer.application",
            "shdocvw.internetexplorer",
            "xmlhttp",
            "freethreadedxmlhttp",
            "msxml2.freethreadedxmlhttp",
            "serverxmlhttp",
            "winhttprequest",
            "internetexplorer",
            "inetctls.inet",
            "mswinsock.winsock",
        ],
    ),
    sign(
        Goes::Can,
        &[Internet, Change],
        How::Windows,
        "Download files",
        &["urldownloadtofile", "urldownloadtocachefile"],
    ),
    sign(
        Goes::Can,
        &[Internet],
        How::Windows,
        WEB,
        &[
            "internetopen",
            "internetopenurl",
            "internetconnect",
            "httpopenrequest",
            "httpsendrequest",
            "winhttpopen",
            "winhttpconnect",
            "wsastartup",
        ],
    ),
    sign(
        Goes::Can,
        &[Internet],
        How::Method,
        WEB,
        &["webservice", "mapnetworkdrive"],
    ),
    sign(
        Goes::Can,
        &[Internet, Open],
        How::Method,
        "Open a link, which can be a web page or a file",
        &["followhyperlink"],
    ),
    sign(
        Goes::Can,
        &[Internet],
        How::Object,
        "Use Windows\u{2019} network details, such as shared drives and the person\u{2019}s user name",
        &[
            "wscript.network",
            "iwshruntimelibrary.wshnetwork",
            "wshnetwork",
        ],
    ),
    sign(
        Goes::Can,
        &[Email],
        How::Object,
        OUTLOOK,
        &["outlook.application"],
    ),
    sign(
        Goes::Can,
        &[Email],
        How::Object,
        "Send email",
        &["cdo.message", "cdonts.newmail", "mapi.session"],
    ),
    sign(
        Goes::Can,
        &[Email],
        How::Method,
        "Send email",
        &["sendmail", "sendforreview", "replywithchanges"],
    ),
    sign(
        Goes::Can,
        &[Email],
        How::Word,
        "Send email",
        &["mailenvelope", "routingslip", "xldialogsendmail"],
    ),
    sign(
        Goes::Can,
        &[Email],
        How::Windows,
        "Send email",
        &["mapisendmail"],
    ),
    sign(
        Goes::Unsure,
        &[Email, Internet],
        How::Method,
        "Sends something, and the rules can\u{2019}t tell what or where",
        &["send"],
    ),
    sign(
        Goes::Can,
        &[Open],
        How::Method,
        READS,
        &[
            "workbooks.open",
            "documents.open",
            "presentations.open",
            "opentext",
            "openxml",
            "opentextfile",
            "insertfile",
            "insertfromfile",
            "loadfromfile",
        ],
    ),
    sign(
        Goes::Can,
        &[Open, Internet],
        How::Method,
        "Put pictures or other files into this one",
        &[
            "addpicture",
            "addoleobject",
            "pictures.insert",
            "addmediaobject2",
        ],
    ),
    sign(
        Goes::Can,
        &[Open],
        How::Function,
        "Look for files, or at their details",
        &["dir", "getattr", "filelen", "filedatetime"],
    ),
    sign(
        Goes::Can,
        &[Open, Change, Delete],
        How::Object,
        "Use a part of Windows that can read, change and delete files",
        &["scripting.filesystemobject", "filesystemobject"],
    ),
    sign(
        Goes::Can,
        &[Open, Change],
        How::Object,
        EITHER,
        &["adodb.stream"],
    ),
    sign(
        Goes::Can,
        &[Open, Internet],
        How::Object,
        "Read XML, which can come from a file or the internet",
        &[
            "msxml2.domdocument",
            "microsoft.xmldom",
            "msxml.domdocument",
            "domdocument",
        ],
    ),
    sign(
        Goes::Unsure,
        &[Open, Internet, Data],
        How::Method,
        "Opens something, and the rules can\u{2019}t tell what",
        &["open"],
    ),
    sign(
        Goes::Can,
        &[Change],
        How::Statement,
        SAVES,
        &["filecopy", "mkdir", "setattr"],
    ),
    sign(
        Goes::Can,
        &[Change],
        How::Method,
        SAVES,
        &[
            "savetofile",
            "createtextfile",
            "copyfile",
            "movefile",
            "copyfolder",
            "movefolder",
            "createfolder",
            "exportasfixedformat",
            "exportasfixedformat2",
            "exportasfixedformat3",
            "saveas",
            "saveas2",
            "savecopyas",
            "save",
            "export",
        ],
    ),
    sign(
        Goes::Can,
        &[Change],
        How::Windows,
        SAVES,
        &["copyfile", "copyfileex", "movefile", "movefileex", "writefile"],
    ),
    sign(
        Goes::Can,
        &[Delete],
        How::Statement,
        DELETES,
        &["kill", "rmdir"],
    ),
    sign(
        Goes::Can,
        &[Delete],
        How::Method,
        DELETES,
        &["deletefile", "deletefolder"],
    ),
    sign(
        Goes::Can,
        &[Delete],
        How::Windows,
        DELETES,
        &["deletefile", "shfileoperation", "removedirectory"],
    ),
    sign(
        Goes::Can,
        &[Settings],
        How::Statement,
        REGISTRY,
        &["savesetting", "deletesetting"],
    ),
    sign(
        Goes::Can,
        &[Settings],
        How::Method,
        REGISTRY,
        &[
            "regwrite",
            "regdelete",
            "setstringvalue",
            "setexpandedstringvalue",
            "setdwordvalue",
            "setbinaryvalue",
        ],
    ),
    sign(
        Goes::Can,
        &[Settings],
        How::Windows,
        REGISTRY,
        &[
            "regsetvalue",
            "regsetvalueex",
            "regcreatekey",
            "regcreatekeyex",
            "regdeletekey",
            "regdeletevalue",
        ],
    ),
    sign(
        Goes::Can,
        &[Settings],
        How::Assigned,
        "Turn Office\u{2019}s own warnings on or off",
        &["displayalerts"],
    ),
    sign(
        Goes::Can,
        &[Settings],
        How::Assigned,
        "Change whether macros run in files that it opens",
        &["automationsecurity"],
    ),
    sign(
        Goes::Can,
        &[Office],
        How::Object,
        OFFICE,
        &[
            "word.application",
            "word.document",
            "excel.application",
            "excel.sheet",
            "powerpoint.application",
            "access.application",
            "outlook.application",
            "onenote.application",
            "publisher.application",
            "visio.application",
            "msproject.application",
        ],
    ),
    sign(
        Goes::Can,
        &[Data],
        How::Object,
        "Connect to a database",
        &[
            "adodb.connection",
            "adodb.recordset",
            "adodb.command",
            "adox.catalog",
            "dao.dbengine",
        ],
    ),
    sign(
        Goes::Can,
        &[Data, Open],
        How::Method,
        "Connect to a database",
        &["opendatabase"],
    ),
    sign(
        Goes::Can,
        &[Data, Internet, Open],
        How::Method,
        OUTSIDE,
        &[
            "querytables.add",
            "queries.add",
            "connections.add",
            "connections.add2",
            "refreshall",
            "updatelink",
            "changelink",
            "xmlimport",
        ],
    ),
    sign(
        Goes::Can,
        &[Code],
        How::Word,
        "Read or change macro code",
        &["vbproject", "vbprojects", "activevbproject", "vbcomponents", "vbcomponent", "codemodule", "vbe"],
    ),
    sign(
        Goes::Can,
        &[Code],
        How::Method,
        "Read or change macro code",
        &["addfromstring", "organizercopy", "createeventproc"],
    ),
    sign(
        Goes::Can,
        &[Keys],
        How::Method,
        "Press keys as if somebody were typing",
        &["sendkeys"],
    ),
    sign(
        Goes::Can,
        &[Itself],
        How::Method,
        "Run later by itself, at a time that it sets",
        &["ontime"],
    ),
    sign(
        Goes::Can,
        &[Itself],
        How::Word,
        "Run by itself when something happens in Office",
        &["withevents"],
    ),
    sign(Goes::Can, &[Programs, Office], How::Method, "Start another Microsoft program", &["activatemicrosoftapp"]),
    sign(Goes::Can, &[Programs], How::Method, "Start or control another program", &["ddeinitiate", "ddeexecute", "ddepoke", "dderequest", "sendwindowmessage", "appactivate"]),
    sign(Goes::Can, &[Programs], How::Word, STARTS, &["ppactionrunprogram", "wdfielddde", "wdfieldddeauto"]),
    sign(Goes::Can, &[Programs, Open], How::Method, "Open something that\u{2019}s kept inside the file, with the program it belongs to", &["doverb", "verb", "oleformat.activate", "oleformat.open", "oleformat.edit", "oleobjects.activate", "oleobject.activate"]),
    sign(Goes::Can, &[Programs, Data], How::Method, "Get live data from another program", &["rtd"]),
    sign(Goes::Unsure, &[Programs], How::Assigned, "Sets something to run, and the rules can\u{2019}t tell what", &["run"]),
    sign(Goes::Can, &[Itself], How::Method, "Run by itself when somebody presses a key, or when linked data changes", &["onkey", "keybindings.add", "setlinkondata"]),
    sign(Goes::Can, &[Itself], How::Assigned, "Run by itself when something happens in Office", &["oncalculate", "ondata", "onentry", "onsheetactivate", "onsheetdeactivate", "ondoubleclick", "onwindow", "entrymacro", "exitmacro"]),
    sign(Goes::Can, &[Internet, Open], How::Method, "Open a link, which can be a web page or a file", &["follow"]),
    sign(Goes::Can, &[Internet], How::Method, WEB, &["navigate", "navigate2", "addwebvideo", "addmediaobjectfromembedtag", "broadcast.start"]),
    sign(Goes::Can, &[Internet, Change], How::Method, "Publish something, or put it in a shared library", &["publish", "publishpost", "republishpost", "publishslides", "publishpicture", "publishtodocs", "checkin", "checkinwithversion", "checkout"]),
    sign(Goes::Can, &[Email], How::Method, "Send email or a fax", &["sendmailer", "forwardmailer", "sendfax", "sendfaxoverinternet", "route", "maillogon"]),
    sign(Goes::Can, &[Email], How::Word, "Send email", &["wdsendtoemail", "xldialogmaillogon"]),
    sign(Goes::Can, &[Email, Change], How::Method, "Merge letters, which can print them, save them or send them by email", &["mailmerge.execute"]),
    sign(Goes::Can, &[Open], How::Function, READS, &["loadpicture"]),
    sign(Goes::Can, &[Open], How::Method, READS, &["addfromfile", "openlinks", "open2007", "openasdocument", "protectedviewwindows.open", "mergeworkbook", "mergewithbaseline", "compare", "comparedocuments", "openthemefile", "applytheme", "applydocumenttheme", "applytemplate", "applytemplate2", "copystylesfromtemplate", "loadbuildingblocks", "loadfile", "linkformat.update", "updatefromfile"]),
    sign(Goes::Can, &[Open, Internet], How::Method, "Bring in data, pictures or code from a file or a web address", &["import", "importfromfile", "addpicture2", "addmediaobject", "addpicturebullet", "userpicture", "usertextured", "setdisplaypicturefromfile", "setbackgroundpicture", "loadsettings", "xmlmaps.add"]),
    sign(Goes::Can, &[Open, Internet], How::Word, "Bring in pictures or text from another file", &["wdfieldincludepicture", "wdfieldincludetext", "wdfieldimport"]),
    sign(Goes::Can, &[Open], How::Method, "Ask somebody to choose a file", &["getopenfilename", "getsaveasfilename", "filedialog"]),
    sign(Goes::Can, &[Open], How::Assigned, "Use another file as the template, or as the source of a link", &["attachedtemplate", "sourcefullname"]),
    sign(Goes::Unsure, &[Open], How::Method, "Combines data, which can come from other files", &["consolidate"]),
    sign(Goes::Unsure, &[Open, Change], How::Word, "Uses one of Office\u{2019}s own boxes, which can open or save files", &["dialogs"]),
    sign(Goes::Can, &[Change], How::Method, SAVES, &["saveasxmldata", "saveasodc", "savecopyas2", "exportfragment", "exporttovisio", "savecharttemplate", "createnewdocument", "createdatasource", "createheadersource"]),
    sign(Goes::Can, &[Settings], How::Assigned, "Change settings in Windows, or in a settings file", &["privateprofilestring", "profilestring"]),
    sign(Goes::Can, &[Settings], How::Assigned, "Stop people from interrupting it", &["enablecancelkey"]),
    sign(Goes::Can, &[Data, Internet, Open], How::Method, OUTSIDE, &["opendatasource", "openheadersource", "insertdatabase", "querytable.refresh", "querytables.refresh", "oledbconnection.refresh", "odbcconnection.refresh", "workbookconnection.refresh", "connections.refresh", "connections.addfromfile", "addconnection", "createmodelworkbookconnection", "changeconnection", "makeconnection", "reconnect", "converttolinkeddatatype", "opencurrentdatabase", "openrecordset", "sqlopen", "sqlrequest", "sqlexecquery", "sqlretrieve"]),
    sign(Goes::Can, &[Data, Internet, Open], How::Word, OUTSIDE, &["xlsrcexternal", "xlsrcquery", "xlexternal", "wdfielddatabase"]),
    sign(Goes::Unsure, &[Data, Internet, Open], How::Method, "Refreshes something, which can get data from outside this file", &["refresh", "refreshtable", "refreshdata"]),
    sign(Goes::Unsure, &[Data], How::Method, "Carries out a search, a query or a command, and the rules can\u{2019}t tell which", &["execute"]),
    sign(Goes::Can, &[Internet], How::Method, WEB, &["system.connect"]),
    sign(Goes::Can, &[Open], How::Method, READS, &["opennorepairdialog", "applypolicy"]),
    sign(Goes::Can, &[Open, Internet], How::Method, "Bring in data, pictures or code from a file or a web address", &["load", "add3dmodel", "add3dmodel2"]),
    sign(Goes::Can, &[Change], How::Method, SAVES, &["savepicture", "createcubefile"]),
    sign(Goes::Can, &[Open], How::Assigned, "Use another file as the template, or as the source of a link", &["xmlsavethroughxslt"]),
    sign(Goes::Unsure, &[Open, Change], How::Assigned, "Names a file to use, and the rules can\u{2019}t tell how", &["filename"]),
    sign(Goes::Can, &[Data, Internet, Open], How::Assigned, OUTSIDE, &["connection", "commandtext", "sourceconnectionfile", "sourcedatafile", "editwebpage"]),
    // The rest make the whole list less certain.
    sign(
        Goes::Hides,
        &[],
        How::Word,
        "Can change macro code, so other code may run than what\u{2019}s here",
        &["vbproject", "vbprojects", "activevbproject", "vbcomponents", "vbcomponent", "codemodule", "vbe"],
    ),
    sign(
        Goes::Hides,
        &[],
        How::Method,
        "Can change macro code, so other code may run than what\u{2019}s here",
        &["addfromstring", "organizercopy", "createeventproc"],
    ),
    sign(
        Goes::Hides,
        &[],
        How::Method,
        "Presses keys, and those can do anything that a person can",
        &["sendkeys"],
    ),
    sign(
        Goes::Hides,
        &[],
        How::Function,
        "Picks what to use by its name, as it runs",
        &["callbyname"],
    ),
    sign(
        Goes::Hides,
        &[],
        How::Method,
        "Runs an old kind of Excel macro, kept as text",
        &["executeexcel4macro"],
    ),
    sign(
        Goes::Hides,
        &[],
        How::Function,
        "Turns text back to front, which can hide what it says",
        &["strreverse"],
    ),
    sign(
        Goes::Hides,
        &[],
        How::Method,
        "Runs code that\u{2019}s kept as text",
        &["addcode", "executestatement"],
    ),
    sign(
        Goes::Hides,
        &[],
        How::Method,
        "Loads an add-in, which has code of its own",
        &["addins.add", "addins2.add", "registerxll"],
    ),
    sign(
        Goes::Hides,
        &[],
        How::Object,
        "Runs code that\u{2019}s kept as text",
        &["msscriptcontrol.scriptcontrol", "scriptcontrol"],
    ),
    sign(Goes::Hides, &[], How::Word, "Uses an old kind of Excel macro", &["excel4macrosheets", "excel4intlmacrosheets", "xlexcel4macrosheet", "xlexcel4intlmacrosheet"]),
    sign(Goes::Hides, &[], How::Method, "Runs the macros of another file", &["runautomacros", "runautomacro"]),
    sign(Goes::Hides, &[], How::Method, "Picks one of Office\u{2019}s own commands by its name", &["executemso"]),
    sign(Goes::Hides, &[], How::Assigned, "Loads an add-in, which has code of its own", &["installed"]),
    sign(Goes::Hides, &[], How::Assigned, "Uses a template, which can have macros of its own", &["attachedtemplate"]),
    sign(Goes::Hides, &[], How::Assigned, "Changes which files open when Excel starts, and those can have code", &["altstartuppath"]),
];
/// Objects that only hold things in memory. Nothing is said about these, just as the findings say nothing.
const HOLDERS: [&str; 12] = [
    "collection",
    "vba.collection",
    "scripting.dictionary",
    "dictionary",
    "vbscript.regexp",
    "vbscript_regexp_55.regexp",
    "regexp",
    "msforms.dataobject",
    "dataobject",
    "system.collections.arraylist",
    "system.collections.sortedlist",
    "stdole.stdfont",
];
/// What each finding is about, so that nothing it points at is ever called not found. A finding with details of more than
/// one kind has a line for each. The last ones are about hiding, or are covered by what's here already.
const FINDINGS: [(&str, &str, &[Ability]); 23] = [
    ("macro-autorun", "", &[Itself]),
    ("macro-runs-program", "", &[Programs]),
    ("child-powershell", "", &[Programs]),
    ("encoded-command", "", &[Programs]),
    ("system-tool-abuse", "", &[Programs]),
    ("native-injection", "", &[Programs]),
    ("credential-theft", "", &[Programs]),
    ("macro-wmi", "", &[Programs, Settings]),
    ("network-command", "", &[Internet]),
    ("macro-email", "", &[Email, Office]),
    ("macro-files", "Reads or changes", &[Open, Change, Delete]),
    ("macro-files", "Creates or", &[Change]),
    ("macro-files", "Deletes", &[Delete]),
    ("macro-registry", "", &[Settings]),
    ("macro-security-tamper", "", &[Settings]),
    ("macro-database", "", &[Data]),
    ("macro-changes-macros", "", &[Code]),
    ("macro-sendkeys", "", &[Keys]),
    ("macro-windows-api", "", &[]),
    ("macro-download-and-run", "", &[Programs, Internet, Change]),
    ("macro-dynamic-code", "", &[]),
    ("macro-hidden-text", "", &[]),
    ("more-findings", "", &[]),
];

/// Names that Office runs when a file opens, and the events of a sheet, workbook or document that AUTORUN hasn't got.
const ON_OPENING: [&str; 4] = ["autoopen", "auto_open", "document_open", "workbook_open"];
const EVENTS: [&str; 33] = [
    "workbook_addinuninstall",
    "workbook_aftersave",
    "workbook_beforeprint",
    "workbook_deactivate",
    "workbook_newchart",
    "workbook_newsheet",
    "workbook_sheetactivate",
    "workbook_sheetbeforedelete",
    "workbook_sheetbeforedoubleclick",
    "workbook_sheetbeforerightclick",
    "workbook_sheetcalculate",
    "workbook_sheetchange",
    "workbook_sheetdeactivate",
    "workbook_sheetfollowhyperlink",
    "workbook_sheetselectionchange",
    "workbook_windowdeactivate",
    "workbook_windowresize",
    "worksheet_beforedelete",
    "worksheet_beforedoubleclick",
    "worksheet_beforerightclick",
    "worksheet_change",
    "worksheet_deactivate",
    "worksheet_followhyperlink",
    "worksheet_pivottableupdate",
    "worksheet_selectionchange",
    "worksheet_tableupdate",
    "document_buildingblockinsert",
    "document_contentcontrolafteradd",
    "document_contentcontrolbeforedelete",
    "document_contentcontrolonexit",
    "document_sync",
    "document_xmlafterinsert",
    "onslideshowterminate",
];
/// A name that starts like this may be an event too. A newer Office can have ones that aren't in the list.
const LIKE_EVENTS: [&str; 6] = [
    "workbook_",
    "worksheet_",
    "document_",
    "chart_",
    "auto_",
    "onslideshow",
];

/// Events that a box or a button on a sheet fires while somebody uses it, or when its value changes.
const CONTROLS: [&str; 6] = [
    "_change",
    "_lostfocus",
    "_mouseenter",
    "_mouseleave",
    "_mousemove",
    "_painting",
];
/// Word's own commands. It runs a macro with one of these names instead.
const COMMANDS: [&str; 17] = [
    "editcopy",
    "editcut",
    "editpaste",
    "fileclose",
    "filecloseall",
    "fileexit",
    "filenew",
    "filenewdefault",
    "fileopen",
    "fileprint",
    "fileprintdefault",
    "filesave",
    "filesaveall",
    "filesaveas",
    "filetemplates",
    "toolsmacro",
    "viewvbcode",
];

type Found = (&'static Sign, Option<&'static str>);
/// Signs by the last part of their name, so that reading a word never means going through them all.
static CALLS: LazyLock<HashMap<&'static str, Vec<Found>>> = LazyLock::new(|| {
    let mut out: HashMap<_, Vec<Found>> = HashMap::new();
    let called = |s: &&Sign| !matches!(s.how, How::Object | How::Windows);
    for sign in SIGNS.iter().filter(called) {
        for name in sign.names {
            let (owner, last) = match name.split_once('.') {
                Some((owner, last)) => (Some(owner), last),
                None => (None, *name),
            };
            out.entry(last).or_default().push((sign, owner));
        }
    }
    out
});
/// The same for programs and libraries, and for functions in Windows, by their whole name.
type Names = HashMap<&'static str, Vec<&'static Sign>>;
fn by_name(how: How) -> Names {
    let mut out: Names = HashMap::new();
    for sign in SIGNS.iter().filter(|s| s.how == how) {
        for name in sign.names {
            out.entry(name).or_default().push(sign);
        }
    }
    out
}
static OBJECTS: LazyLock<Names> = LazyLock::new(|| by_name(How::Object));
static WINDOWS: LazyLock<Names> = LazyLock::new(|| by_name(How::Windows));
/// Formulas and fields that can do something, for text that the code may put in the file. `text` is lowercase.
fn in_text(text: &str) -> Option<(&'static [Ability], &'static str)> {
    let has = |names: &[&str]| names.iter().any(|n| text.contains(n));
    let formula = text.trim_start().starts_with(['=', '+', '-', '@']);
    Some(if starts_by_formula(text) || has(&["ddeauto "]) {
        (&[Programs], "Has a formula that can start another program")
    } else if formula && has(&["rtd(", "call(", "register.id(", "exec("]) {
        (&[Programs], "Has a formula that can use another program")
    } else if formula && has(&["webservice(", "image("]) {
        (
            &[Internet],
            "Has a formula that gets something from a web address",
        )
    } else if formula && has(&[".xls"]) {
        (&[Open], "Has a formula that reads another workbook")
    } else if ["url;", "text;", "odbc;", "oledb;", "finder;"]
        .iter()
        .any(|w| text.trim_start().starts_with(w))
    {
        (
            &[Data, Internet, Open],
            "Has text that says where to get data from",
        )
    } else if has(&["includepicture ", "includetext "]) {
        (&[Open, Internet], "Has a field that brings in another file")
    } else {
        return None;
    })
}

/// Words before a name that only give it, or end something. What follows isn't used there.
const NAMES_IT: [&str; 26] = [
    "sub",
    "function",
    "get",
    "let",
    "set",
    "dim",
    "static",
    "private",
    "public",
    "global",
    "const",
    "as",
    "byval",
    "byref",
    "optional",
    "paramarray",
    "goto",
    "gosub",
    "event",
    "end",
    "exit",
    "new",
    "next",
    "implements",
    "type",
    "enum",
];
/// Words after a name that show it's a value and not a call.
const VALUE_AFTER: [&str; 14] = [
    "as", "and", "or", "xor", "then", "else", "is", "like", "mod", "eqv", "imp", "to", "step", "in",
];
/// What's given to a function: the text at its start, and whether that's all of it.
#[derive(Default)]
struct Given {
    name: Option<String>,
    text: String,
    /// The first word in it.
    word: Option<String>,
    whole: bool,
    empty: bool,
}
impl Given {
    /// A value of Office's own, such as xlWBATWorksheet.
    fn constant(&self) -> bool {
        let word = self.word.as_deref().filter(|_| self.text.is_empty());
        word.is_some_and(|w| w.starts_with("xl") || w.starts_with("wd") || w.starts_with("mso"))
    }
}
/// One line of code, without anything in it that's a comment.
struct Code {
    line: Line,
}
impl Code {
    fn written(&self, name: &str) -> String {
        short(&self.line.written(name))
    }
    fn at(&self, i: usize) -> Option<&Token> {
        self.line.tokens.get(i)
    }
    fn word(&self, i: usize) -> Option<&str> {
        self.line.word(i)
    }
    fn mark(&self, i: usize, c: char) -> bool {
        self.at(i) == Some(&Token::Mark(c))
    }
    /// A ":" that ends a statement. The one in "Name:=" doesn't.
    fn ends(&self, i: usize) -> bool {
        (self.mark(i, ':') && !self.mark(i + 1, '=')) || self.word(i) == Some("else")
    }
    fn starts(&self, i: usize) -> bool {
        let Some(before) = i.checked_sub(1) else {
            return true;
        };
        self.ends(before)
            || self.word(before) == Some("then")
            // An old line number.
            || (before == 0 && self.word(0).is_some_and(|w| w.bytes().all(|b| b.is_ascii_digit())))
    }
    fn end(&self, from: usize) -> usize {
        let all = self.line.tokens.len().min(from + LONGEST);
        (from..all).find(|i| self.ends(*i)).unwrap_or(all)
    }
    /// The word before the dot before this one. It's "workbooks" for `Workbooks(1).Close` too.
    fn owner(&self, i: usize) -> Option<&str> {
        let dot = i.checked_sub(1).filter(|d| self.mark(*d, '.'))?;
        if self.line.gaps[dot] == Gap::Blank {
            return None;
        }
        let before = dot.checked_sub(1)?;
        match self.mark(before, ')') {
            true => self.word(self.opens(before)?.checked_sub(1)?),
            false => self.word(before),
        }
    }
    /// The bracket that goes with the ")" at `end`.
    fn opens(&self, end: usize) -> Option<usize> {
        let mut depth = 0_usize;
        (end.saturating_sub(LONGEST)..=end).rev().find(|n| {
            depth += usize::from(self.mark(*n, ')'));
            depth -= usize::from(self.mark(*n, '('));
            depth == 0
        })
    }
    /// The "=" after `x.y` or `x.y(1, 2)` at `i`, if that's what comes next.
    fn equals(&self, i: usize) -> bool {
        if !self.mark(i + 1, '(') {
            return self.mark(i + 1, '=');
        }
        let (mut depth, all) = (0_usize, self.line.tokens.len());
        let end = (i + 1..all.min(i + LONGEST)).find(|n| {
            depth += usize::from(self.mark(*n, '('));
            depth -= usize::from(self.mark(*n, ')'));
            depth == 0
        });
        end.is_some_and(|n| self.mark(n + 1, '='))
    }
    fn dotted(&self, i: usize) -> bool {
        i >= 1 && self.mark(i - 1, '.')
    }
    /// VBA.Shell and VBA.Interaction.Shell are Shell, whatever else has that name.
    fn vbas_own(&self, i: usize) -> bool {
        matches!(
            self.owner(i),
            Some("vba" | "interaction" | "filesystem" | "strings")
        )
    }
    fn before(&self, i: usize) -> Option<&str> {
        self.word(i.checked_sub(1)?)
    }
    fn given(&self, i: usize) -> bool {
        match self.at(i + 1) {
            None => false,
            Some(Token::Mark('.' | '!')) => self.line.begins_value(i + 1),
            Some(Token::Mark(c)) => !"=.,):;<>*/\\^!&+-".contains(*c),
            Some(Token::Word(w)) => !VALUE_AFTER.contains(&w.as_str()),
            Some(Token::Text(_)) => true,
        }
    }
    fn used(&self, i: usize, how: How) -> bool {
        let named_here = self.before(i).is_some_and(|w| NAMES_IT.contains(&w));
        let alone = !self.dotted(i) && !named_here && self.given(i);
        let statement = alone && (self.starts(i) || self.before(i) == Some("call"));
        // "Save" on a line of its own, in the workbook's own module.
        let bare = self.starts(i) && self.at(i + 1).is_none();
        match how {
            How::Statement => statement || (self.vbas_own(i) && self.given(i)),
            How::Function => alone || (self.vbas_own(i) && self.given(i)),
            How::Method => {
                let dotted = self.dotted(i) && !self.mark(i + 1, '=');
                dotted || statement || bare || (alone && self.mark(i + 1, '('))
            }
            How::Assigned => self.equals(i) && self.assigns(i),
            How::Word => true,
            How::Object | How::Windows => false,
        }
    }
    /// Whether "x.y.z =" gives a value, and doesn't compare it with one.
    fn assigns(&self, i: usize) -> bool {
        let mut at = i;
        while !self.starts(at) {
            at -= 1;
            if self.mark(at, ')') {
                let Some(open) = self.opens(at) else {
                    return false;
                };
                at = open;
                continue;
            }
            let word = matches!(self.word(at), Some(w) if !["if", "elseif", "while", "until", "case", "print"].contains(&w));
            if !(word || self.mark(at, '.')) || i - at > LONGEST {
                return false;
            }
        }
        true
    }
    /// What's given to the function at `i`, with or without brackets.
    fn arguments(&self, i: usize) -> Vec<Given> {
        let brackets = self.mark(i + 1, '(');
        let (mut at, end) = (i + 1 + usize::from(brackets), self.end(i));
        let blank = || Given {
            whole: true,
            empty: true,
            ..Default::default()
        };
        let (mut out, mut depth) = (vec![blank()], 0_usize);
        while at < end {
            let last = out.len() - 1;
            let given = &mut out[last];
            match &self.line.tokens[at] {
                Token::Mark(')') if depth == 0 => return out,
                Token::Mark(')') => depth -= 1,
                Token::Mark('(') => depth += 1,
                Token::Mark(',') if depth == 0 => out.push(blank()),
                Token::Mark('&' | '+') => {}
                Token::Word(w) if self.mark(at + 1, ':') && self.mark(at + 2, '=') => {
                    given.name = Some(w.clone());
                    at += 2;
                }
                Token::Text(text) => {
                    given.empty = false;
                    if given.text.len() + text.len() > 4096 {
                        // No name is this long.
                        given.whole = false;
                    }
                    if given.whole {
                        given.text.push_str(text);
                    }
                }
                other => {
                    (given.whole, given.empty) = (false, false);
                    if let (Token::Word(w), None) = (other, &given.word) {
                        given.word = Some(w.clone());
                    }
                }
            }
            at += 1;
        }
        if brackets {
            // It never ended, so nobody knows what's given.
            out.iter_mut().for_each(|g| g.whole = false);
        }
        out
    }
}
/// The code, and nothing else. A comment can go on in the next line, and "Rem" can come after Then. The findings read both
/// as code, which is fine for them: they point at a little too much.
fn code(source: &str) -> (Vec<Code>, String) {
    let (mut clean, mut inside) = (String::with_capacity(source.len()), false);
    for text in source.lines() {
        let trimmed = text.trim_end();
        let more = trimmed.ends_with(" _") || trimmed.ends_with("\t_") || trimmed == "_";
        if inside {
            inside = more;
        } else {
            inside = more && tokens(&trimmed[..trimmed.len() - 1]).comment.is_some();
            clean.push_str(text);
        }
        clean.push('\n');
    }
    let all = lines(&clean).into_iter().map(|line| {
        let mut code = Code { line };
        let rem =
            (0..code.line.tokens.len()).find(|i| code.word(*i) == Some("rem") && code.starts(*i));
        let (tokens, gaps) = (&mut code.line.tokens, &mut code.line.gaps);
        // [Kill] is the same name as Kill.
        let kept = std::mem::take(tokens).into_iter().zip(std::mem::take(gaps));
        let kept = kept.take(rem.unwrap_or(usize::MAX));
        let bracket = |t: &Token| matches!(t, Token::Mark('[' | ']'));
        (*tokens, *gaps) = kept.filter(|(t, _)| !bracket(t)).unzip();
        code
    });
    (all.collect(), clean)
}
/// What the file gives names of its own to. `Kill x` is something else if the file has its own Kill.
#[derive(Default)]
struct Own {
    /// Macros, which an object of the file's own can have too: x.Save.
    macros: HashSet<String>,
    /// Those, and every variable.
    all: HashSet<String>,
}
impl Own {
    fn of(code: &[Code]) -> Self {
        let mut own = Self::default();
        for c in code {
            let (mut heading, mut list) = (false, false);
            for i in 0..c.line.tokens.len() {
                if c.starts(i) {
                    let mut first = (i..i + 4).map_while(|n| c.word(n));
                    heading = first.any(|w| matches!(w, "sub" | "function" | "property"));
                    let gives = ["dim", "private", "public", "static", "global", "const"];
                    list = c.word(i).is_some_and(|w| gives.contains(&w));
                }
                let Some(word) = c.word(i).filter(|w| *w != "withevents") else {
                    continue;
                };
                let before = c.before(i);
                let macro_name =
                    heading && matches!(before, Some("sub" | "function" | "get" | "let" | "set"));
                let comma = i > 0 && c.mark(i - 1, ',');
                let bracket = i > 0 && c.mark(i - 1, '(');
                let variable = (heading || list)
                    && (comma
                        || (heading && bracket)
                        || c.word(i + 1) == Some("as")
                        || before
                            .is_some_and(|w| NAMES_IT.contains(&w) && w != "as" && w != "new"));
                if macro_name {
                    own.macros.insert(word.into());
                }
                if macro_name || variable {
                    own.all.insert(word.into());
                }
            }
        }
        own
    }
}

struct Entry {
    order: usize,
    said: Said,
    /// Left out if one of these is certain anyway.
    unless: &'static [Ability],
    last: u32,
}
/// A list that stays short, whatever is in the file.
#[derive(Default)]
struct List {
    all: Vec<Entry>,
    left_out: usize,
}
impl List {
    fn add(&mut self, about: &'static [Ability], keep: bool, says: String, line: u32) {
        let order = about.first().map_or(0, |a| *a as usize);
        if let Some(e) = self.all.iter_mut().find(|e| e.said.says == says) {
            if e.last != line {
                e.last = line;
                if e.said.lines.len() < PLACES {
                    e.said.lines.push(line);
                } else {
                    e.said.more += 1;
                }
            }
        } else if self.all.len() < MOST {
            self.all.push(Entry {
                order,
                said: Said {
                    says,
                    lines: vec![line],
                    more: 0,
                },
                unless: if keep { &[] } else { about },
                last: line,
            });
        } else {
            self.left_out += 1;
        }
    }
    fn done(mut self, certain: &BTreeSet<Ability>) -> Vec<Said> {
        self.all
            .retain(|e| !e.unless.iter().any(|a| certain.contains(a)));
        self.all.sort_by_key(|e| e.order);
        let mut out: Vec<Said> = self.all.into_iter().map(|e| e.said).collect();
        if self.left_out > 0 {
            out.push(Said {
                says: "There\u{2019}s more like this than fits here".into(),
                lines: vec![],
                more: self.left_out,
            });
        }
        out
    }
}
#[derive(Default)]
struct Reader {
    own: Own,
    /// The file's own modules, lowercase.
    modules: HashSet<String>,
    hides: List,
    can: List,
    unsure: List,
    certain: BTreeSet<Ability>,
    /// Anything with a sign of it, certain or not.
    seen: BTreeSet<Ability>,
    /// It uses something that no rule knows, which could do anything.
    strange: bool,
}
impl Reader {
    fn add(&mut self, goes: Goes, about: &'static [Ability], says: impl Into<String>, line: u32) {
        self.seen.extend(about);
        match goes {
            Goes::Can => {
                self.certain.extend(about);
                self.can.add(about, true, says.into(), line);
            }
            Goes::Unsure => self.unsure.add(about, false, says.into(), line),
            Goes::Hides => self.hides.add(about, true, says.into(), line),
        }
    }
    fn hides(&mut self, says: &str, line: u32) {
        self.add(Goes::Hides, &[], says, line);
    }
    /// Something whose meaning the file could have changed, so it's said even if the same thing is certain elsewhere.
    fn unknown(&mut self, about: &'static [Ability], says: String, line: u32) {
        self.seen.extend(about);
        self.unsure.add(about, true, says, line);
    }
    fn line(&mut self, c: &Code, in_type: bool) {
        let at = c.line.number;
        let odd =
            |c: char| disguises(c) || c == '\u{fffd}' || ('\u{2400}'..='\u{2426}').contains(&c);
        if c.line.tokens.iter().any(|t| match t {
            Token::Word(w) => w.chars().any(odd),
            Token::Mark(c) => odd(*c),
            Token::Text(_) => false,
        }) {
            self.hides("Has characters in the code that can\u{2019}t be seen", at);
        }
        for token in &c.line.tokens {
            if let Token::Text(text) = token {
                if let Some((about, says)) = in_text(&text.to_lowercase()) {
                    self.unknown(about, says.into(), at);
                }
            }
        }
        let mut i = 0;
        while i < c.line.tokens.len() {
            if c.word(i) == Some("declare") {
                let end = c.end(i);
                self.declare(c, i, end);
                i = end.max(i + 1);
                continue;
            }
            self.word(c, i, in_type);
            i += 1;
        }
    }
    fn declare(&mut self, c: &Code, i: usize, end: usize) {
        let at = c.line.number;
        let after = |word: &str| (i..end).find(|n| c.word(*n) == Some(word)).map(|n| n + 1);
        let called = after("sub").or_else(|| after("function"));
        // The real name comes after Alias, if the code calls it something else.
        let real = match after("alias").and_then(|n| c.at(n)) {
            Some(Token::Text(t)) => Some(t.to_lowercase()),
            Some(_) => None,
            None => called.and_then(|n| c.word(n)).map(str::to_owned),
        };
        if let Some(real) = real {
            // Most have two versions, such as ShellExecuteA and ShellExecuteW.
            let short = real.strip_suffix(['a', 'w']).unwrap_or(&real);
            let signs = WINDOWS.get(real.as_str()).or_else(|| WINDOWS.get(short));
            if let Some(sign) = signs.and_then(|s| s.first()) {
                self.add(sign.goes, sign.about, sign.says, at);
            }
        }
        self.hides(
            "Uses code in Windows or another library, which isn\u{2019}t in this file",
            at,
        );
    }
    fn word(&mut self, c: &Code, i: usize, in_type: bool) {
        let at = c.line.number;
        let Some(word) = c.word(i) else {
            return;
        };
        match word {
            "sub" | "function" if !matches!(c.before(i), Some("end" | "exit")) => {
                if let Some(name) = c.word(i + 1) {
                    self.event(c, name);
                }
            }
            "createobject" | "getobject" if c.used(i, How::Function) || c.dotted(i) => {
                if self.own.macros.contains(word) {
                    self.theirs(c, word, &[Programs]);
                } else if word == "createobject" {
                    self.create(&c.arguments(i), at);
                } else {
                    self.get(&c.arguments(i), at);
                }
            }
            "new" => self.make(c, i),
            "outlook"
                if c.mark(i + 1, '.') && !c.dotted(i) && !self.own.all.contains("outlook") =>
            {
                self.object("outlook.application", "Outlook.Application", at);
            }
            "open" if c.starts(i) && c.given(i) => {
                let end = c.end(i);
                let word = |w: &str| (i..end).find(|n| c.word(*n) == Some(w));
                if word("as").is_some() {
                    match word("for").and_then(|n| c.word(n + 1)) {
                        Some("input") => self.add(Goes::Can, &[Open], READS, at),
                        Some("output" | "append") => self.add(Goes::Can, &[Change], SAVES, at),
                        _ => self.add(Goes::Can, &[Open, Change], EITHER, at),
                    }
                    return;
                }
            }
            // Name old As new. In a Type, "Name As String" only describes something.
            "name" if c.starts(i) && c.given(i) && !in_type => {
                if (i..c.end(i)).any(|n| c.word(n) == Some("as")) {
                    self.add(Goes::Can, &[Change], "Rename or move files", at);
                }
            }
            "savechanges" if c.mark(i + 1, ':') && c.mark(i + 2, '=') => {
                if !matches!(c.word(i + 3), Some("false" | "wddonotsavechanges" | "0")) {
                    self.add(Goes::Can, &[Change], SAVES, at);
                }
            }
            "close" if c.dotted(i) && c.given(i) => {
                // x.Close True saves it. So does one that only the running code knows.
                let n = i + 1 + usize::from(c.mark(i + 1, '('));
                let doesnt = ["false", "0", "wddonotsavechanges", "savechanges"];
                if !c.mark(n, ')') && !c.word(n).is_some_and(|w| doesnt.contains(&w)) {
                    if self.own.macros.contains(word) {
                        self.theirs(c, word, &[Change]);
                    } else {
                        self.add(Goes::Can, &[Change], SAVES, at);
                    }
                }
            }
            "add" => {
                let (name, place) = match c.owner(i) {
                    Some("workbooks" | "documents") => ("template", 0),
                    Some("sheets" | "worksheets") => ("type", 3),
                    _ => ("filename", usize::MAX),
                };
                let all = c.arguments(i);
                let given = all.iter().find(|g| g.name.as_deref() == Some(name));
                let given = given.or(all.get(place).filter(|g| g.name.is_none()));
                if given.is_some_and(|g| !g.empty && !g.constant()) {
                    self.add(
                        Goes::Can,
                        &[Open],
                        "Make something new from another file",
                        at,
                    );
                }
            }
            // Cells are merged too, with nothing or only True.
            "merge" if c.dotted(i) && c.given(i) => {
                let n = i + 1 + usize::from(c.mark(i + 1, '('));
                let cells = ["true", "false", "across", "mergeto"];
                if !c.mark(n, ')') && !c.word(n).is_some_and(|w| cells.contains(&w)) {
                    let says = "Merges something, which can be another file";
                    self.add(Goes::Unsure, &[Open], says, at);
                }
            }
            "execute" if c.owner(i) == Some("find") => return,
            // "Load Form1" only gets one of the file's own forms ready.
            "load" if !c.dotted(i) => return,
            "evaluate" if c.used(i, How::Function) || (c.dotted(i) && c.mark(i + 1, '(')) => {
                if c.arguments(i).first().is_some_and(|g| !g.whole) {
                    self.hides("Works out a formula that it puts together as it runs", at);
                }
            }
            "run"
                if c.owner(i) == Some("application")
                    || (c.used(i, How::Function) && !self.own.all.contains("run")) =>
            {
                match c.arguments(i).first() {
                    Some(g) if !g.whole => {
                        self.hides("Picks which macro to run as it runs", at);
                    }
                    Some(g) if g.text.contains('!') => {
                        self.hides("Runs a macro by a name that can be in another file", at);
                    }
                    _ => {}
                }
                return;
            }
            _ => {}
        }
        let Some(signs) = CALLS.get(word) else {
            return;
        };
        // Workbooks.Open is known, so it isn't also an Open that could be anything.
        let known = signs
            .iter()
            .any(|(_, owner)| owner.is_some() && c.owner(i) == *owner);
        for (sign, owner) in signs {
            if known && sign.goes == Goes::Unsure {
                continue;
            }
            let owned = owner.is_none() || c.owner(i) == *owner;
            if !owned || !c.used(i, sign.how) {
                continue;
            }
            let theirs = match c.dotted(i) {
                true => owner.is_none() && !c.vbas_own(i) && self.own.macros.contains(word),
                false => self.own.all.contains(word),
            };
            if theirs {
                self.theirs(c, word, sign.about);
            } else {
                self.add(sign.goes, sign.about, sign.says, at);
            }
        }
    }
    fn theirs(&mut self, c: &Code, word: &str, about: &'static [Ability]) {
        let name = c.written(word);
        let says = format!(
            "Has something of its own called {name}, so the rules can\u{2019}t tell what using it does"
        );
        self.unknown(about, says, c.line.number);
    }
    fn event(&mut self, c: &Code, name: &str) {
        let written = c.written(name);
        let like = LIKE_EVENTS.iter().any(|p| name.starts_with(p))
            || DRAWN.iter().chain(&CONTROLS).any(|d| name.ends_with(d));
        let (goes, says) = if ON_OPENING.contains(&name) {
            (
                Goes::Can,
                "Run by itself when the file opens, going by the name",
            )
        } else if AUTORUN.contains(&name) || EVENTS.contains(&name) {
            (Goes::Can, "Run by itself at other times, going by the name")
        } else if like {
            let says = format!(
                "Has a macro with a name like those that Office runs by itself ({written})"
            );
            return self.unknown(&[Itself], says, c.line.number);
        } else if COMMANDS.contains(&name) {
            let says = format!("Has a macro that Word runs instead of its own command ({written})");
            return self.unknown(&[Itself], says, c.line.number);
        } else {
            return;
        };
        self.add(goes, &[Itself], format!("{says} {written}"), c.line.number);
    }
    fn create(&mut self, given: &[Given], at: u32) {
        let class = given
            .iter()
            .find(|g| g.name.as_deref() == Some("class"))
            .or(given.first());
        match class {
            Some(g) if g.whole => self.object(&g.text.to_lowercase(), &g.text, at),
            _ => self.hides(WHICH, at),
        }
        if given
            .get(1)
            .is_some_and(|g| !g.empty && !(g.whole && g.text.is_empty()))
        {
            self.add(
                Goes::Can,
                &[Internet],
                "Use a program on another computer",
                at,
            );
        }
    }
    fn get(&mut self, given: &[Given], at: u32) {
        let class = |g: &&Given| g.name.as_deref() == Some("class");
        let second = given.get(1).filter(|g| g.name.is_none());
        let class = given.iter().find(class).or(second).filter(|g| !g.empty);
        if let Some(g) = class {
            match g.whole {
                true => self.object(&g.text.to_lowercase(), &g.text, at),
                false => self.hides(WHICH, at),
            }
        }
        let path = given.first().filter(|g| g.name.as_deref() != Some("class"));
        let Some(path) = path.filter(|g| !g.empty) else {
            return;
        };
        let text = path.text.trim_start().to_lowercase();
        if text.starts_with("winmgmts") {
            self.add(Goes::Can, &[Programs, Settings], WMI, at);
        } else if text.starts_with("new:")
            || text.contains("script:")
            || text.contains("scriptlet:")
        {
            self.hides("Uses another program, named by its ID or by an address", at);
        } else if text.contains("://") {
            self.strange = true;
            self.unknown(
                &[Internet],
                format!("Uses something at an address ({})", short(&path.text)),
                at,
            );
        } else if !path.whole {
            self.hides(WHICH, at);
        } else if !text.is_empty() {
            self.add(Goes::Can, &[Open], READS, at);
        }
    }
    /// New Outlook.Application, and "As New" in a Dim.
    fn make(&mut self, c: &Code, i: usize) {
        let Some(name) = c.line.made(i) else {
            return;
        };
        let last = name.rsplit('.').next().unwrap_or(&name);
        if !self.modules.contains(last) {
            self.object(&name, &c.written(&name), c.line.number);
        }
    }
    /// `name` is lowercase, and `written` is how the code has it.
    fn object(&mut self, name: &str, written: &str, at: u32) {
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        let mut name = name.trim();
        // MSXML2.XMLHTTP.6.0 and MSXML2.XMLHTTP60 are versions of one thing.
        while let Some((front, _)) = name.rsplit_once('.').filter(|(_, v)| digits(v)) {
            name = front;
        }
        let known = |n: &str| HOLDERS.contains(&n) || OBJECTS.contains_key(n);
        if !known(name) {
            name = name.trim_end_matches(|c: char| c.is_ascii_digit());
        }
        if name.is_empty() || HOLDERS.contains(&name) {
            return;
        }
        if !known(name) {
            self.strange = true;
            let says = format!(
                "Uses something that the rules don\u{2019}t know ({})",
                short(written)
            );
            return self.unknown(&[], says, at);
        }
        for sign in OBJECTS.get(name).into_iter().flatten() {
            if sign.says == OFFICE {
                let program = written.trim().split('.').next().unwrap_or_default();
                let says = format!("{OFFICE} ({})", short(program));
                self.add(sign.goes, sign.about, says, at);
            } else {
                self.add(sign.goes, sign.about, sign.says, at);
            }
        }
    }
    /// Whatever the findings point at is at least not known. `clean` has no comments that go on in the next line, so what
    /// hides the code really is code. False if the findings had too much to list.
    fn findings(&mut self, source: &str, clean: &str) -> bool {
        let found = review(source);
        let same = source.lines().eq(clean.lines());
        for f in &if same { found.clone() } else { review(clean) } {
            let odd = self.hides.all.is_empty() && f.rule == "macro-dynamic-code";
            if f.rule == "macro-hidden-text" || odd {
                self.hides(&f.detail, f.line.unwrap_or(0));
            }
        }
        let mut all = true;
        for f in found {
            let at = f.line.unwrap_or(0);
            match f.rule.as_str() {
                "more-findings" => all = false,
                rule => {
                    let about = FINDINGS
                        .iter()
                        .filter(|(r, detail, _)| *r == rule && f.detail.starts_with(detail));
                    for a in about.flat_map(|(_, _, about)| about.iter()) {
                        if self.seen.insert(*a) {
                            let phrase = a.phrase();
                            let says =
                                format!("Mentions {phrase}, perhaps only in text or a comment");
                            self.unsure.add(std::slice::from_ref(a), true, says, at);
                        }
                    }
                }
            }
        }
        all
    }
}
const WHICH: &str = "Uses another program, but works out which one as it runs";
fn short(text: &str) -> String {
    text.trim().chars().take(80).collect()
}

/// `source` is the listing that reviewers see, so that line numbers match. `modules` are the names of its modules.
pub fn of<'a>(source: &str, modules: impl Iterator<Item = &'a str>) -> Summary {
    let (code, clean) = code(source);
    let mut reader = Reader {
        own: Own::of(&code),
        modules: modules.map(str::to_lowercase).collect(),
        ..Default::default()
    };
    let mut in_type = false;
    for c in &code {
        let first = usize::from(matches!(c.word(0), Some("private" | "public")));
        if c.word(first) == Some("type") && c.word(first + 1).is_some() {
            in_type = true;
        } else if c.word(0) == Some("end") && c.word(1) == Some("type") {
            in_type = false;
        }
        reader.line(c, in_type);
    }
    let all = reader.findings(source, &clean);
    if !all {
        reader.hides.add(
            &[],
            true,
            "Has more to point out than fits in the findings".into(),
            0,
        );
    }
    let (certain, seen) = (reader.certain, reader.seen);
    let mut hides = reader.hides.done(&certain);
    let left_out = match (hides.is_empty(), reader.strange) {
        (false, _) => Some(HIDDEN),
        (true, true) => Some(STRANGE),
        (true, false) => None,
    };
    let absent = ALL
        .iter()
        .filter(|a| left_out.is_none() && !seen.contains(a));
    hides.iter_mut().for_each(|s| s.lines.retain(|l| *l > 0));
    Summary {
        hides,
        can: reader.can.done(&certain),
        unsure: reader.unsure.done(&certain),
        absent: absent.map(|a| a.phrase()).collect(),
        left_out,
    }
}
#[cfg(test)]
mod tests;
