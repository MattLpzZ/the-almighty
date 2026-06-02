export const WORLD_110 = "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json";

export const COUNTRIES = {
  US:{n:"Estados Unidos",lat:38,lng:-97,w:22},DE:{n:"Alemania",lat:51,lng:10,w:9},JP:{n:"Japón",lat:36,lng:138,w:8},
  BR:{n:"Brasil",lat:-14,lng:-51,w:6},NL:{n:"Países Bajos",lat:52,lng:5,w:5},SG:{n:"Singapur",lat:1.35,lng:103.8,w:4},
  FR:{n:"Francia",lat:46,lng:2,w:5},KR:{n:"Corea del Sur",lat:36,lng:128,w:5},CA:{n:"Canadá",lat:56,lng:-106,w:5},
  AU:{n:"Australia",lat:-25,lng:134,w:3},GB:{n:"Reino Unido",lat:52,lng:-1,w:7},IN:{n:"India",lat:21,lng:78,w:8},
  CN:{n:"China",lat:35,lng:105,w:11},RU:{n:"Rusia",lat:61,lng:100,w:5},ZA:{n:"Sudáfrica",lat:-29,lng:24,w:2},
  MX:{n:"México",lat:23,lng:-102,w:3},AR:{n:"Argentina",lat:-38,lng:-64,w:2},SE:{n:"Suecia",lat:62,lng:15,w:3},
  IT:{n:"Italia",lat:42,lng:12,w:4},ES:{n:"España",lat:40,lng:-4,w:3},PL:{n:"Polonia",lat:52,lng:20,w:3},
  ID:{n:"Indonesia",lat:-5,lng:120,w:3},TW:{n:"Taiwán",lat:24,lng:121,w:3},HK:{n:"Hong Kong",lat:22.3,lng:114.2,w:3},
  AE:{n:"EAU",lat:24,lng:54,w:2},IL:{n:"Israel",lat:31,lng:35,w:2},CH:{n:"Suiza",lat:47,lng:8,w:3},
  IE:{n:"Irlanda",lat:53,lng:-8,w:2},FI:{n:"Finlandia",lat:64,lng:26,w:2},NO:{n:"Noruega",lat:62,lng:10,w:2},
  RO:{n:"Rumania",lat:46,lng:25,w:2},UA:{n:"Ucrania",lat:49,lng:32,w:2},CO:{n:"Colombia",lat:4,lng:-72,w:2},
  CL:{n:"Chile",lat:-33,lng:-71,w:1},EG:{n:"Egipto",lat:27,lng:30,w:1},NG:{n:"Nigeria",lat:10,lng:8,w:2},
  PH:{n:"Filipinas",lat:13,lng:122,w:2},MY:{n:"Malasia",lat:4,lng:109,w:2},TH:{n:"Tailandia",lat:15,lng:100,w:2},
  VN:{n:"Vietnam",lat:14,lng:108,w:2},NZ:{n:"Nueva Zelanda",lat:-41,lng:174,w:1},PT:{n:"Portugal",lat:39.4,lng:-8,w:1},
  DK:{n:"Dinamarca",lat:56,lng:10,w:2},BE:{n:"Bélgica",lat:50.8,lng:4,w:2},CZ:{n:"Chequia",lat:49.8,lng:15.5,w:2},
  AT:{n:"Austria",lat:47.3,lng:13.3,w:1},HU:{n:"Hungría",lat:47,lng:20,w:1},GR:{n:"Grecia",lat:39,lng:22,w:1},
  PE:{n:"Perú",lat:-10,lng:-76,w:1},EC:{n:"Ecuador",lat:-2,lng:-78,w:1},DO:{n:"Rep. Dominicana",lat:19,lng:-70,w:1},
};

export const PORTS = {
  21:{n:"FTP",r:"high",cat:"transfer"},22:{n:"SSH",r:"medium",cat:"remote"},23:{n:"Telnet",r:"critical",cat:"remote"},
  25:{n:"SMTP",r:"medium",cat:"mail"},53:{n:"DNS",r:"low",cat:"infra"},80:{n:"HTTP",r:"medium",cat:"web"},
  110:{n:"POP3",r:"high",cat:"mail"},143:{n:"IMAP",r:"medium",cat:"mail"},443:{n:"HTTPS",r:"low",cat:"web"},
  445:{n:"SMB",r:"critical",cat:"file"},993:{n:"IMAPS",r:"low",cat:"mail"},1433:{n:"MSSQL",r:"critical",cat:"db"},
  3306:{n:"MySQL",r:"high",cat:"db"},3389:{n:"RDP",r:"critical",cat:"remote"},5432:{n:"PostgreSQL",r:"high",cat:"db"},
  5900:{n:"VNC",r:"critical",cat:"remote"},6379:{n:"Redis",r:"high",cat:"db"},8080:{n:"HTTP-Alt",r:"medium",cat:"web"},
  8443:{n:"HTTPS-Alt",r:"low",cat:"web"},27017:{n:"MongoDB",r:"high",cat:"db"},9200:{n:"Elasticsearch",r:"high",cat:"db"},
  11211:{n:"Memcached",r:"critical",cat:"db"},2181:{n:"Zookeeper",r:"high",cat:"infra"},9092:{n:"Kafka",r:"medium",cat:"infra"},
  161:{n:"SNMP",r:"high",cat:"infra"},502:{n:"Modbus",r:"critical",cat:"ics"},47808:{n:"BACnet",r:"critical",cat:"ics"},
  1883:{n:"MQTT",r:"high",cat:"iot"},5683:{n:"CoAP",r:"high",cat:"iot"},8883:{n:"MQTT-TLS",r:"medium",cat:"iot"},
};

export const BANNERS = {
  21:["220 ProFTPD 1.3.5","220 vsftpd 3.0.3","220 Pure-FTPd"],
  22:["SSH-2.0-OpenSSH_8.9p1 Ubuntu","SSH-2.0-OpenSSH_9.6","SSH-2.0-dropbear_2024"],
  80:["Server: nginx/1.26.1","Server: Apache/2.4.59","Server: cloudflare","Server: LiteSpeed"],
  443:["HTTP/2 200 server:nginx","HTTP/2 200 server:AmazonS3","HTTP/2 200 server:gws"],
  445:["Windows Server 2022 SMB","Samba 4.19"],
  3306:["8.0.37 MySQL Community","10.11.7-MariaDB"],
  3389:["RDP Protocol 10.12","Windows RDP TLS"],
  5432:["PostgreSQL 16.3","PostgreSQL 15.7"],
  6379:["REDIS 7.2.5","REDIS 7.0.15"],
  27017:["MongoDB 7.0.12","MongoDB 6.0.16"],
  502:["Modbus/TCP Gateway","Schneider Modicon M340"],
  1883:["mosquitto/2.0.18","EMQ X 5.5"],
};

export const ORGS = [
  "Amazon AWS","Google Cloud","Microsoft Azure","DigitalOcean","OVH SAS","Hetzner Online",
  "Linode/Akamai","Vultr Holdings","Cloudflare","Alibaba Cloud","Tencent Cloud","Oracle Cloud",
  "IBM Cloud","Scaleway","UpCloud","Contabo","Hostinger","Leaseweb","Rackspace","Fastly",
];

export const DEVS = [
  {t:"Web Server",i:"🖥️",os:["nginx/1.26","Apache/2.4","IIS/10.0","Caddy 2.8","LiteSpeed 6"]},
  {t:"Database",i:"🗄️",os:["MySQL 8.0","PostgreSQL 16","MongoDB 7.0","Redis 7.2","MariaDB 11"]},
  {t:"IoT Device",i:"📡",os:["Embedded Linux","ESP32 FW","Tasmota 14","Zigbee Hub"]},
  {t:"Router/Switch",i:"🌐",os:["RouterOS 7.14","OpenWrt 23","Cisco IOS-XE","Juniper Junos"]},
  {t:"IP Camera",i:"📷",os:["Hikvision 4.x","Dahua DH-IPC","Axis ACAP","Reolink NVR"]},
  {t:"NAS",i:"💾",os:["Synology DSM 7.2","TrueNAS 13","QNAP QTS 5.1","UnRAID 7"]},
  {t:"Mail Server",i:"📧",os:["Postfix 3.9","Exchange 2019","Zimbra 10","hMailServer"]},
  {t:"Firewall",i:"🛡️",os:["FortiOS 7.6","PAN-OS 11.2","pfSense 2.8","OPNsense 24"]},
  {t:"SCADA/ICS",i:"⚡",os:["Siemens S7-1500","Allen-Bradley","Schneider M580","ABB AC500"]},
  {t:"Printer",i:"🖨️",os:["HP JetDirect","Xerox FreeFlow","Canon MEAP","Epson Connect"]},
  {t:"VoIP System",i:"📞",os:["Asterisk 21","FreePBX 17","Cisco UCM 15","3CX v20"]},
  {t:"Cloud VM",i:"☁️",os:["Ubuntu 24.04","Amazon Linux 2023","Alpine 3.20","Debian 13"]},
  {t:"Smart TV",i:"📺",os:["Tizen 8.0","webOS 24","Android TV 14","Roku OS 13"]},
  {t:"Industrial PLC",i:"🏭",os:["Siemens TIA","Rockwell Studio","Codesys 3.5","Beckhoff TwinCAT"]},
];

export const CVE_DB = [
  {id:"CVE-2024-3094",sev:"CRITICAL",s:10,name:"XZ Utils Backdoor",desc:"Compromiso de la cadena de suministro en xz-utils"},
  {id:"CVE-2024-21762",sev:"CRITICAL",s:9.8,name:"FortiOS Out-of-Bound Write",desc:"Ejecución remota de código en FortiOS SSL VPN"},
  {id:"CVE-2024-1709",sev:"CRITICAL",s:10,name:"ScreenConnect Auth Bypass",desc:"Bypass de autenticación en ConnectWise ScreenConnect"},
  {id:"CVE-2024-27198",sev:"CRITICAL",s:9.8,name:"TeamCity Auth Bypass",desc:"Bypass de autenticación en JetBrains TeamCity"},
  {id:"CVE-2024-0012",sev:"CRITICAL",s:9.8,name:"PAN-OS Management Auth Bypass",desc:"Acceso no autorizado a gestión de PAN-OS"},
  {id:"CVE-2023-44487",sev:"HIGH",s:7.5,name:"HTTP/2 Rapid Reset DDoS",desc:"Ataque DoS en protocolo HTTP/2"},
  {id:"CVE-2023-46805",sev:"CRITICAL",s:9.1,name:"Ivanti Connect Secure Bypass",desc:"Bypass de autenticación en Ivanti"},
  {id:"CVE-2024-4577",sev:"CRITICAL",s:9.8,name:"PHP CGI Argument Injection",desc:"Inyección de argumentos en PHP-CGI"},
  {id:"CVE-2024-38063",sev:"CRITICAL",s:9.8,name:"Windows TCP/IP RCE",desc:"Ejecución remota via paquetes IPv6"},
  {id:"CVE-2024-47575",sev:"CRITICAL",s:9.8,name:"FortiManager Missing Auth",desc:"Falta de autenticación en FortiManager"},
  {id:"CVE-2023-36884",sev:"HIGH",s:8.3,name:"Office HTML RCE",desc:"RCE via documentos Office"},
  {id:"CVE-2024-23113",sev:"CRITICAL",s:9.8,name:"FortiOS Format String",desc:"Vulnerabilidad de formato en FortiOS"},
  {id:"CVE-2024-9474",sev:"HIGH",s:7.2,name:"PAN-OS Privilege Escalation",desc:"Escalación de privilegios en PAN-OS"},
  {id:"CVE-2024-20353",sev:"HIGH",s:8.6,name:"Cisco ASA DoS",desc:"Denegación de servicio en Cisco ASA"},
  {id:"CVE-2024-29824",sev:"CRITICAL",s:9.6,name:"Ivanti EPM SQL Injection",desc:"Inyección SQL en Ivanti EPM"},
];

export const ATTACK_TYPES = [
  "Brute Force SSH","Port Scan","SQL Injection","DDoS SYN Flood","Malware C2","Ransomware Beacon",
  "DNS Exfiltration","Credential Stuffing","Web Shell Upload","Directory Traversal","Buffer Overflow",
  "XSS Reflected","API Abuse","Cryptominer","Botnet Recruitment",
];
