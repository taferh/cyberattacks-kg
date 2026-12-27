"""Product categories by keyword rule (ADR 0036, competency question 3).

A product named in a vulnerability catalogue ("Ivanti Connect Secure", "Progress MOVEit Transfer") is put in one
category of vocab:product-category by the first rule whose pattern matches "vendor product". The result is an
inferred fact (rule `product-category`), never a source's statement. Rules are ordered: the more specific first,
so Cisco IOS is a network device and Apple iOS an operating system.
"""

from __future__ import annotations

import re

RULE = "product-category"
EXTRACTOR = "rules:product-category@0.1"  # the same for every converter that applies the rule

RULES: list[tuple[str, str]] = [
    ("ai-ml", r"\b(ray|mlflow|langchain|langflow|ollama|hugging ?face|tensorflow|pytorch|comfyui|anyscale|openai|nvidia triton|litellm|langsmith)\b"),
    ("file-transfer", r"moveit|goanywhere|file transfer|accellion|\bfta\b|cleo|crushftp|wing ftp|serv-u|\bftp\b|sharefile|kiteworks|aspera|faspex|http file server|\bhfs\b"),
    ("vpn-remote-access", r"\bvpn\b|connect secure|pulse (connect )?secure|policy secure|globalprotect|anyconnect|"
                          r"netscaler|citrix (adc|gateway|application delivery)|secure access|remote access|\bsma ?\d|"
                          r"\bsma\b|ssl ?vpn|horizon|access gateway|workspace one access|ivanti (connect|policy)"),
    ("remote-management", r"connectwise|screenconnect|kaseya|\bvsa\b|solarwinds|n-able|simplehelp|manageengine|beyondtrust|"
                          r"\brmm\b|teamviewer|anydesk|endpoint manager|\bepmm\b|mobileiron|\bmdm\b|desktop central|"
                          r"servicedesk|orion|pdq|remote support|privileged remote access|nagios|prtg|whatsup gold|sysaid|saltstack|\bsalt\b|forticlient ems|"
                          r"cloud services appliance|opsview|zabbix"),
    ("virtualisation", r"esxi|vcenter|vmware|hyper-?v|xenserver|citrix hypervisor|kubernetes|docker|openshift|vsphere|cloud foundation"),
    ("email-server", r"exchange|zimbra|roundcube|\bexim\b|smtp|mail ?server|mdaemon|smartermail|email security|mailenable|email gateway"),
    ("collaboration", r"sharepoint|confluence|\bteams\b|webex|zoom|moodle|\bwiki\b|mitel|micollab|mivoice|freepbx|"
                      r"unified communications|trueconf|telemessage|whatsapp|telegram|\bpbx\b|\bvoip\b"),
    ("developer-tools", r"jenkins|gitlab|github|teamcity|jetbrains|bitbucket|\bnpm\b|\bci/cd\b|artifactory|tj-actions|\bgit\b|"
                        r"visual studio|\.net framework|\bjava( se)?\b|python|node\.js"),
    ("browser", r"chrome|chromium|firefox|safari|internet explorer|\bedge\b|webkit|\bv8\b|\bskia\b|\bangle\b|mojo|flash player|silverlight|\bjava plug"),
    ("office-documents", r"\boffice\b|\bword\b|excel|powerpoint|outlook|acrobat|reader|winrar|7-zip|libreoffice|"
                         r"foxit|wordpad|publisher|\bmshtml\b|visio"),
    ("identity-access", r"active directory|netlogon|kerberos|\bokta\b|\badfs\b|\bldap\b|single sign|\bsso\b|identity|"
                        r"\biam\b|authentication|\bcas\b|access manager|keycloak"),
    ("backup-storage", r"veeam|backup|\bnas\b|qnap|synology|storage|asustor|commvault|arcserve|veritas|minio|centrestack|triofox|ahsay"),
    ("database", r"sql server|oracle database|mysql|postgres|mongodb|redis|elasticsearch|couchdb|\bdb2\b"),
    ("security-product", r"antivirus|anti-virus|defender|endpoint protection|trend micro|symantec|mcafee|forcepoint|"
                         r"\bsophos (?!firewall)|\besets?\b|kaspersky|crowdstrike|sentinelone|malware protection|"
                         r"\bwaf\b|security gateway(?! firewall)|data risk manager|fortisandbox"),
    ("firewall-network", r"firewall|pan-os|fortios|fortigate|fortiproxy|fortiweb|fortimanager|fortianalyzer|\basa\b|\bftd\b|"
                         r"cisco ios|\bios xe\b|\bios xr\b|\bnx-os\b|router|switch|big-ip|sonicos|junos|zyxel|draytek|"
                         r"netgear|tp-link|mikrotik|routeros|check point|smart install|adaptive security|firepower|"
                         r"\bf5\b|arista|ubiquiti|aruba|load balancer|sd-wan|wireless lan|\bwlc\b|firebox|fortinet multiple|expedition|ivanti sentry"),
    ("iot-ot", r"camera|\bdvr\b|\bnvr\b|hikvision|dahua|\bplc\b|scada|\bics\b|siemens|schneider|rockwell|"
               r"d-link|realtek|\biot\b|printer|avtech|tenda|totolink|linksys|digiever|gpon|\bont\b|\bonu\b|"
               r"modem|baicells|smart|surveillance|lorex|geovision"),
    ("operating-system", r"windows|win32k|linux kernel|\bkernel\b|macos|\bios\b|ipados|android|\bos x\b|watchos|"
                         r"visionos|tvos|solaris|\baix\b|freebsd|\bclfs\b|common log file|print spooler|smbv?\d?|"
                         r"\brdp\b|remote desktop|\bwin\b|\bntfs\b|\bdwm\b|lsass|graphics component|apple multiple|mobile devices|chipsets|\bgpu\b|"
                         r"pixel|\bsudo\b|firmware|exynos"),
    ("web-server-app", r"apache|nginx|\biis\b|weblogic|struts|spring|log4j|tomcat|\bphp\b|drupal|wordpress|joomla|"
                       r"coldfusion|jboss|websphere|magento|adobe commerce|netweaver|e-business suite|\bsap\b|"
                       r"liferay|telerik|sitecore|\.net|asp\.net|jquery|\bcms\b|web server|application server|"
                       r"peoplesoft|\berp\b|crm|jira|zoho|vbulletin|craft cms|laravel|openfire|bamboo|middleware|geoserver|metabase|grafana|"
                       r"qlik|pentaho|rails|cpanel|\bpanel\b|dotnetnuke|servicenow|wso2|apriso|veracore|"
                       r"product lifecycle|magicinfo"),
]
_COMPILED = [(cat, re.compile(rx, re.I)) for cat, rx in RULES]


def category(vendor: str, product: str) -> str:
    """The product's category (a vocab:product-category key); 'other' when no rule fits."""
    text = f"{vendor} {product}"
    for cat, rx in _COMPILED:
        if rx.search(text):
            return cat
    return "other"
