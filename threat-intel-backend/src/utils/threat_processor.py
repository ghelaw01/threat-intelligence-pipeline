import re
import json
import time
import asyncio
import requests
import feedparser
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Any, Optional
from textblob import TextBlob
import pandas as pd
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.cluster import KMeans
import nltk
import warnings
warnings.filterwarnings('ignore')

# Download required NLTK data
try:
    nltk.data.find('tokenizers/punkt')
except LookupError:
    nltk.download('punkt')

try:
    nltk.data.find('corpora/stopwords')
except LookupError:
    nltk.download('stopwords')

from nltk.corpus import stopwords
from nltk.tokenize import word_tokenize, sent_tokenize

class ThreatIntelligenceProcessor:
    """
    Real-time threat intelligence processing and analysis system
    """
    
    def __init__(self):
        self.stop_words = set(stopwords.words('english'))
        self.ioc_patterns = self._load_ioc_patterns()
        self.threat_keywords = self._load_threat_keywords()
        self.malware_families = self._load_malware_families()
        self.attack_techniques = self._load_attack_techniques()
        
    def _load_ioc_patterns(self) -> Dict[str, str]:
        """Load IOC extraction patterns"""
        return {
            'ip_address': r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
            'domain': r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b',
            'url': r'https?://(?:[-\w.])+(?:[:\d]+)?(?:/(?:[\w/_.])*(?:\?(?:[\w&=%.])*)?(?:#(?:\w*))?)?',
            'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'md5': r'\b[a-fA-F0-9]{32}\b',
            'sha1': r'\b[a-fA-F0-9]{40}\b',
            'sha256': r'\b[a-fA-F0-9]{64}\b',
            'file_path': r'[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*',
            'registry_key': r'HKEY_[A-Z_]+\\[^\\]+(?:\\[^\\]+)*',
            'cve': r'CVE-\d{4}-\d{4,}',
            'bitcoin_address': r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b'
        }
    
    def _load_threat_keywords(self) -> Dict[str, List[str]]:
        """Load threat classification keywords"""
        return {
            'malware': [
                'malware', 'virus', 'trojan', 'ransomware', 'spyware', 'adware',
                'rootkit', 'backdoor', 'keylogger', 'botnet', 'worm', 'rat',
                'banking trojan', 'cryptominer', 'stealer', 'loader', 'dropper'
            ],
            'phishing': [
                'phishing', 'spear phishing', 'whaling', 'business email compromise',
                'bec', 'credential harvesting', 'fake login', 'spoofed email',
                'social engineering', 'pretexting', 'baiting'
            ],
            'vulnerability': [
                'vulnerability', 'exploit', 'zero-day', '0-day', 'cve',
                'security flaw', 'buffer overflow', 'sql injection', 'xss',
                'remote code execution', 'privilege escalation', 'denial of service'
            ],
            'apt': [
                'apt', 'advanced persistent threat', 'nation state', 'state sponsored',
                'cyber espionage', 'targeted attack', 'sophisticated attack',
                'long-term campaign', 'stealth operation'
            ],
            'cybercrime': [
                'cybercrime', 'financial fraud', 'credit card fraud', 'identity theft',
                'money laundering', 'cryptocurrency theft', 'online fraud',
                'payment card skimming', 'atm skimming'
            ],
            'infrastructure': [
                'botnet', 'command and control', 'c2', 'c&c', 'infrastructure',
                'bulletproof hosting', 'fast flux', 'domain generation algorithm',
                'dga', 'proxy network', 'tor network'
            ]
        }
    
    def _load_malware_families(self) -> List[str]:
        """Load known malware families"""
        return [
            'emotet', 'trickbot', 'qakbot', 'dridex', 'zeus', 'gozi', 'ursnif',
            'cobalt strike', 'metasploit', 'mimikatz', 'powershell empire',
            'lazarus', 'apt1', 'apt28', 'apt29', 'apt40', 'carbanak', 'fin7',
            'ryuk', 'conti', 'lockbit', 'revil', 'darkside', 'maze', 'egregor',
            'stuxnet', 'flame', 'duqu', 'gauss', 'regin', 'equation group'
        ]
    
    def _load_attack_techniques(self) -> Dict[str, List[str]]:
        """Load MITRE ATT&CK techniques"""
        return {
            'initial_access': [
                'spear phishing attachment', 'spear phishing link', 'supply chain compromise',
                'exploit public-facing application', 'external remote services',
                'drive-by compromise', 'trusted relationship'
            ],
            'execution': [
                'command and scripting interpreter', 'user execution', 'scheduled task',
                'windows management instrumentation', 'native api', 'shared modules'
            ],
            'persistence': [
                'boot or logon autostart execution', 'scheduled task', 'registry run keys',
                'winlogon helper dll', 'authentication package', 'logon script'
            ],
            'privilege_escalation': [
                'process injection', 'access token manipulation', 'bypass user account control',
                'exploitation for privilege escalation', 'hijack execution flow'
            ],
            'defense_evasion': [
                'obfuscated files or information', 'process injection', 'masquerading',
                'disable or modify tools', 'impair defenses', 'indicator removal on host'
            ],
            'credential_access': [
                'credential dumping', 'brute force', 'credential stuffing',
                'password spraying', 'kerberoasting', 'os credential dumping'
            ],
            'discovery': [
                'system information discovery', 'network service scanning',
                'remote system discovery', 'account discovery', 'file and directory discovery'
            ],
            'lateral_movement': [
                'remote services', 'lateral tool transfer', 'remote file copy',
                'exploitation of remote services', 'use alternate authentication material'
            ],
            'collection': [
                'data from local system', 'data from network shared drive',
                'screen capture', 'clipboard data', 'audio capture', 'video capture'
            ],
            'exfiltration': [
                'exfiltration over c2 channel', 'exfiltration over alternative protocol',
                'data transfer size limits', 'scheduled transfer', 'data compressed'
            ],
            'impact': [
                'data destruction', 'data encrypted for impact', 'defacement',
                'disk wipe', 'endpoint denial of service', 'resource hijacking'
            ]
        }
    
    async def process_feed(self, feed_url: str, feed_type: str = 'rss') -> List[Dict[str, Any]]:
        """Process threat intelligence feed"""
        try:
            if feed_type.lower() == 'rss':
                return await self._process_rss_feed(feed_url)
            elif feed_type.lower() == 'json':
                return await self._process_json_feed(feed_url)
            else:
                raise ValueError(f"Unsupported feed type: {feed_type}")
        except Exception as e:
            print(f"Error processing feed {feed_url}: {str(e)}")
            return []
    
    async def _process_rss_feed(self, feed_url: str) -> List[Dict[str, Any]]:
        """Process RSS threat intelligence feed"""
        try:
            feed = feedparser.parse(feed_url)
            items = []
            
            for entry in feed.entries:
                item = {
                    'title': entry.get('title', ''),
                    'description': entry.get('description', ''),
                    'content': entry.get('content', [{}])[0].get('value', '') if entry.get('content') else '',
                    'source_url': entry.get('link', ''),
                    'published_date': self._parse_date(entry.get('published')),
                    'raw_data': entry
                }
                items.append(item)
            
            return items
            
        except Exception as e:
            print(f"Error processing RSS feed: {str(e)}")
            return []
    
    async def _process_json_feed(self, feed_url: str) -> List[Dict[str, Any]]:
        """Process JSON threat intelligence feed"""
        try:
            response = requests.get(feed_url, timeout=30)
            response.raise_for_status()
            data = response.json()
            
            items = []
            if isinstance(data, list):
                for item in data:
                    processed_item = self._normalize_json_item(item)
                    items.append(processed_item)
            elif isinstance(data, dict):
                if 'items' in data:
                    for item in data['items']:
                        processed_item = self._normalize_json_item(item)
                        items.append(processed_item)
                else:
                    processed_item = self._normalize_json_item(data)
                    items.append(processed_item)
            
            return items
            
        except Exception as e:
            print(f"Error processing JSON feed: {str(e)}")
            return []
    
    def _normalize_json_item(self, item: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize JSON feed item to standard format"""
        return {
            'title': item.get('title', item.get('name', '')),
            'description': item.get('description', item.get('summary', '')),
            'content': item.get('content', item.get('details', '')),
            'source_url': item.get('url', item.get('link', '')),
            'published_date': self._parse_date(item.get('published', item.get('date'))),
            'raw_data': item
        }
    
    def _parse_date(self, date_str: Optional[str]) -> Optional[datetime]:
        """Parse date string to datetime object"""
        if not date_str:
            return None
        
        try:
            # Try common date formats
            formats = [
                '%a, %d %b %Y %H:%M:%S %Z',
                '%Y-%m-%dT%H:%M:%S%z',
                '%Y-%m-%d %H:%M:%S',
                '%Y-%m-%d',
                '%d/%m/%Y',
                '%m/%d/%Y'
            ]
            
            for fmt in formats:
                try:
                    return datetime.strptime(date_str, fmt)
                except ValueError:
                    continue
            
            # Fallback: use current time
            return datetime.utcnow()
            
        except Exception:
            return datetime.utcnow()
    
    def analyze_content(self, content: str, title: str = "", description: str = "") -> Dict[str, Any]:
        """Comprehensive analysis of threat intelligence content"""
        start_time = time.time()
        
        # Combine all text for analysis
        full_text = f"{title} {description} {content}".strip()
        
        if not full_text:
            return {'error': 'No content to analyze'}
        
        # Perform analysis
        threat_type, confidence = self.classify_threat_type(full_text)
        severity = self.assess_severity(full_text, threat_type)
        entities = self.extract_entities(full_text)
        iocs = self.extract_iocs(full_text)
        techniques = self.identify_attack_techniques(full_text)
        malware_families = self.identify_malware_families(full_text)
        sentiment_score = self.analyze_sentiment(full_text)
        tags = self.generate_tags(full_text, threat_type, entities, iocs)
        
        processing_time = time.time() - start_time
        
        return {
            'threat_type': threat_type,
            'confidence': confidence,
            'severity': severity,
            'entities': entities,
            'indicators': iocs,
            'attack_techniques': techniques,
            'malware_families': malware_families,
            'sentiment_score': sentiment_score,
            'tags': tags,
            'processing_time': processing_time,
            'processed_at': datetime.utcnow().isoformat()
        }
    
    def classify_threat_type(self, text: str) -> Tuple[str, float]:
        """Classify the type of threat based on content"""
        text_lower = text.lower()
        scores = {}
        
        for threat_type, keywords in self.threat_keywords.items():
            score = 0
            for keyword in keywords:
                count = text_lower.count(keyword.lower())
                score += count * len(keyword.split())  # Weight by keyword length
            scores[threat_type] = score
        
        if not scores or max(scores.values()) == 0:
            return 'unknown', 0.0
        
        max_threat_type = max(scores, key=scores.get)
        total_score = sum(scores.values())
        confidence = scores[max_threat_type] / total_score if total_score > 0 else 0.0
        
        return max_threat_type, min(confidence, 1.0)
    
    def assess_severity(self, text: str, threat_type: str) -> str:
        """Assess the severity of the threat"""
        text_lower = text.lower()
        
        # High severity indicators
        high_severity_keywords = [
            'critical', 'severe', 'emergency', 'immediate', 'urgent',
            'zero-day', '0-day', 'widespread', 'massive', 'global',
            'nation state', 'apt', 'sophisticated', 'targeted'
        ]
        
        # Medium severity indicators
        medium_severity_keywords = [
            'significant', 'important', 'notable', 'concerning',
            'active', 'ongoing', 'campaign', 'coordinated'
        ]
        
        # Low severity indicators
        low_severity_keywords = [
            'minor', 'limited', 'isolated', 'contained',
            'informational', 'advisory', 'awareness'
        ]
        
        high_score = sum(1 for keyword in high_severity_keywords if keyword in text_lower)
        medium_score = sum(1 for keyword in medium_severity_keywords if keyword in text_lower)
        low_score = sum(1 for keyword in low_severity_keywords if keyword in text_lower)
        
        # Adjust based on threat type
        if threat_type in ['apt', 'vulnerability']:
            high_score += 1
        elif threat_type in ['malware', 'phishing']:
            medium_score += 1
        
        if high_score > medium_score and high_score > low_score:
            return 'high'
        elif medium_score > low_score:
            return 'medium'
        else:
            return 'low'
    
    def extract_entities(self, text: str) -> List[Dict[str, Any]]:
        """Extract named entities from text"""
        entities = []
        
        # Pattern-based entity extraction
        entity_patterns = {
            'ORGANIZATION': r'\b(?:Microsoft|Google|Apple|Amazon|Facebook|Twitter|LinkedIn|GitHub|Cisco|IBM|Oracle|Adobe|Intel|NVIDIA|AMD|Dell|HP|Lenovo|Samsung|Sony|LG|Huawei|Xiaomi|OnePlus|Oppo|Vivo|Realme|Nothing|Motorola|Nokia|BlackBerry|HTC|Asus|Acer|MSI|Gigabyte|EVGA|Corsair|Logitech|Razer|SteelSeries|HyperX|Alienware|Origin PC|Falcon Northwest|Digital Storm|Maingear|CyberPowerPC|iBuyPower|NZXT|Thermaltake|Cooler Master|be quiet!|Noctua|Arctic|Scythe|Zalman|Deepcool|ID-Cooling|Cryorig|Phanteks|Fractal Design|Lian Li|Silverstone|In Win|Antec|Rosewill|Seasonic|EVGA|Corsair|Thermaltake|Cooler Master|be quiet!|FSP|XFX|Modular|Non-Modular|Semi-Modular|80 Plus|Bronze|Silver|Gold|Platinum|Titanium|ATX|Micro ATX|Mini ITX|E-ATX|SSI CEB|SSI EEB|XL-ATX|Standard ATX|Extended ATX|Flex ATX|Thin Mini ITX|Nano ITX|Pico ITX|Mobile ITX|Server|Workstation|Gaming|Office|Home|Business|Enterprise|Industrial|Military|Aerospace|Automotive|Medical|Educational|Government|Non-Profit|Retail|Hospitality|Entertainment|Media|Publishing|Broadcasting|Telecommunications|Internet|Software|Hardware|Firmware|Middleware|Operating System|Application|Database|Network|Security|Cloud|AI|ML|IoT|AR|VR|MR|XR|5G|6G|WiFi|Bluetooth|NFC|GPS|LTE|3G|2G|1G|Ethernet|USB|HDMI|DisplayPort|Thunderbolt|Lightning|USB-C|Micro USB|Mini USB|USB-A|USB-B|Type-A|Type-B|Type-C|Male|Female|Adapter|Cable|Connector|Port|Socket|Jack|Plug|Hub|Switch|Router|Modem|Gateway|Firewall|VPN|Proxy|Load Balancer|CDN|DNS|DHCP|NAT|PAT|VLAN|VPN|SSL|TLS|HTTPS|HTTP|FTP|SFTP|SSH|Telnet|SMTP|POP3|IMAP|TCP|UDP|IP|IPv4|IPv6|ICMP|ARP|RARP|BOOTP|TFTP|SNMP|NTP|LDAP|Kerberos|RADIUS|TACACS|OAuth|SAML|OpenID|JWT|API|REST|SOAP|GraphQL|JSON|XML|YAML|CSV|TSV|SQL|NoSQL|MongoDB|MySQL|PostgreSQL|SQLite|Oracle|SQL Server|DB2|Cassandra|Redis|Elasticsearch|Solr|Lucene|Hadoop|Spark|Kafka|RabbitMQ|ActiveMQ|ZeroMQ|MQTT|AMQP|STOMP|WebSocket|gRPC|Thrift|Avro|Protobuf|MessagePack|BSON|CBOR|Smile|Ion|Parquet|ORC|Avro|Delta|Iceberg|Hudi|Kudu|HBase|Accumulo|Phoenix|Drill|Impala|Presto|Trino|Athena|BigQuery|Redshift|Snowflake|Databricks|Synapse|Fabric|Lakehouse|Data Warehouse|Data Lake|Data Mart|ETL|ELT|CDC|Streaming|Batch|Real-time|Near Real-time|Offline|Online|OLTP|OLAP|HTAP|NewSQL|Graph|Time Series|Columnar|Row-based|In-Memory|Distributed|Sharded|Replicated|Partitioned|Clustered|Federated|Virtualized|Containerized|Serverless|Microservices|Monolith|SOA|Event-Driven|Message-Driven|Reactive|Functional|Object-Oriented|Procedural|Declarative|Imperative|Synchronous|Asynchronous|Blocking|Non-Blocking|Concurrent|Parallel|Sequential|Distributed|Centralized|Decentralized|Peer-to-Peer|Client-Server|Master-Slave|Leader-Follower|Active-Passive|Active-Active|Hot-Standby|Cold-Standby|Warm-Standby|Failover|Failback|Load Balancing|Auto Scaling|Horizontal Scaling|Vertical Scaling|Elastic|Scalable|Resilient|Fault-Tolerant|High Availability|Disaster Recovery|Business Continuity|Backup|Restore|Archive|Retention|Compliance|Governance|Security|Privacy|Encryption|Decryption|Hashing|Signing|Authentication|Authorization|Access Control|Identity Management|Single Sign-On|Multi-Factor Authentication|Biometric|Token|Certificate|PKI|CA|CRL|OCSP|HSM|TPM|Secure Element|TEE|Enclave|Sandbox|Isolation|Virtualization|Containerization|Orchestration|Kubernetes|Docker|Podman|LXC|LXD|OpenVZ|Xen|KVM|QEMU|VirtualBox|VMware|Hyper-V|Parallels|UTM|Multipass|Vagrant|Terraform|Ansible|Puppet|Chef|SaltStack|Fabric|Capistrano|Jenkins|GitLab CI|GitHub Actions|Azure DevOps|AWS CodePipeline|Google Cloud Build|CircleCI|Travis CI|AppVeyor|TeamCity|Bamboo|Octopus Deploy|Spinnaker|Argo CD|Flux|Tekton|Drone|Buildkite|Semaphore|Codefresh|Harness|GitOps|DevOps|DevSecOps|SRE|Platform Engineering|Infrastructure as Code|Configuration Management|Continuous Integration|Continuous Deployment|Continuous Delivery|Blue-Green Deployment|Canary Deployment|Rolling Deployment|A/B Testing|Feature Flags|Chaos Engineering|Observability|Monitoring|Logging|Tracing|Metrics|Alerting|Dashboards|APM|RUM|Synthetic Monitoring|Uptime Monitoring|Performance Monitoring|Security Monitoring|Compliance Monitoring|Cost Monitoring|Resource Monitoring|Capacity Planning|Forecasting|Budgeting|FinOps|CloudOps|AIOps|MLOps|DataOps|SecOps|NetOps|ITOps|BizOps|RevOps|Sales|Marketing|Customer Success|Support|HR|Finance|Legal|Procurement|Operations|Engineering|Product|Design|Research|Analytics|Data Science|Machine Learning|Artificial Intelligence|Deep Learning|Neural Networks|Computer Vision|Natural Language Processing|Speech Recognition|Robotics|Automation|IoT|Edge Computing|Fog Computing|5G|6G|Quantum Computing|Blockchain|Cryptocurrency|NFT|DeFi|Web3|Metaverse|AR|VR|MR|XR|Gaming|Esports|Streaming|Content Creation|Social Media|E-commerce|Fintech|Healthtech|Edtech|Proptech|Legaltech|Insurtech|Regtech|Govtech|Cleantech|Greentech|Biotech|Nanotech|Space Tech|Defense Tech|Cyber Security|Information Security|Network Security|Application Security|Cloud Security|Data Security|Identity Security|Endpoint Security|Mobile Security|IoT Security|OT Security|ICS Security|SCADA Security|Critical Infrastructure Security|National Security|Homeland Security|Defense|Military|Intelligence|Surveillance|Reconnaissance|Cyber Warfare|Information Warfare|Electronic Warfare|Psychological Operations|Propaganda|Disinformation|Misinformation|Fake News|Deep Fakes|Social Engineering|Phishing|Spear Phishing|Whaling|Vishing|Smishing|Pretexting|Baiting|Quid Pro Quo|Tailgating|Piggybacking|Shoulder Surfing|Dumpster Diving|Eavesdropping|Wiretapping|Surveillance|Stalking|Harassment|Bullying|Cyberbullying|Trolling|Flaming|Doxxing|Swatting|Revenge Porn|Sextortion|Romance Scams|Investment Scams|Lottery Scams|Charity Scams|Tech Support Scams|IRS Scams|Medicare Scams|Social Security Scams|Grandparent Scams|Emergency Scams|Travel Scams|Employment Scams|Rental Scams|Online Shopping Scams|Auction Scams|Classified Ad Scams|Dating Scams|Friendship Scams|Catfishing|Identity Theft|Credit Card Fraud|Bank Fraud|Wire Fraud|Check Fraud|Tax Fraud|Insurance Fraud|Healthcare Fraud|Welfare Fraud|Unemployment Fraud|Student Loan Fraud|Mortgage Fraud|Real Estate Fraud|Investment Fraud|Securities Fraud|Ponzi Schemes|Pyramid Schemes|Multi-Level Marketing|Advance Fee Fraud|Nigerian Prince Scams|419 Scams|Overpayment Scams|Fake Check Scams|Money Mule|Smurfing|Structuring|Money Laundering|Terrorist Financing|Drug Trafficking|Human Trafficking|Arms Trafficking|Wildlife Trafficking|Art Trafficking|Antiquities Trafficking|Organ Trafficking|Child Exploitation|Child Pornography|Child Abuse|Domestic Violence|Sexual Assault|Rape|Murder|Kidnapping|Extortion|Blackmail|Bribery|Corruption|Embezzlement|Insider Trading|Market Manipulation|Price Fixing|Bid Rigging|Antitrust Violations|Monopolization|Restraint of Trade|Unfair Competition|False Advertising|Deceptive Practices|Consumer Fraud|Elder Abuse|Disability Fraud|Veterans Fraud|Charity Fraud|Religious Fraud|Political Fraud|Election Fraud|Voter Fraud|Campaign Finance Violations|Lobbying Violations|Ethics Violations|Conflict of Interest|Nepotism|Cronyism|Favoritism|Discrimination|Harassment|Retaliation|Whistleblower Protection|Freedom of Information|Privacy Rights|Civil Rights|Human Rights|Constitutional Rights|Due Process|Equal Protection|Freedom of Speech|Freedom of Press|Freedom of Religion|Freedom of Assembly|Right to Bear Arms|Right to Privacy|Right to Vote|Right to Fair Trial|Right to Counsel|Right Against Self-Incrimination|Right Against Unreasonable Search and Seizure|Right Against Cruel and Unusual Punishment|Right to Speedy Trial|Right to Jury Trial|Right to Confront Witnesses|Right to Compulsory Process|Right to Appeal|Habeas Corpus|Presumption of Innocence|Burden of Proof|Standard of Proof|Preponderance of Evidence|Clear and Convincing Evidence|Beyond Reasonable Doubt|Probable Cause|Reasonable Suspicion|Terry Stop|Miranda Rights|Exclusionary Rule|Fruit of Poisonous Tree|Good Faith Exception|Inevitable Discovery|Independent Source|Attenuation|Standing|Mootness|Ripeness|Political Question|Separation of Powers|Checks and Balances|Federalism|Supremacy Clause|Commerce Clause|Necessary and Proper Clause|Tenth Amendment|Fourteenth Amendment|Equal Protection Clause|Due Process Clause|Privileges and Immunities Clause|Full Faith and Credit Clause|Contracts Clause|Takings Clause|Establishment Clause|Free Exercise Clause|Free Speech Clause|Free Press Clause|Assembly Clause|Petition Clause|Second Amendment|Third Amendment|Fourth Amendment|Fifth Amendment|Sixth Amendment|Seventh Amendment|Eighth Amendment|Ninth Amendment|Tenth Amendment|Eleventh Amendment|Twelfth Amendment|Thirteenth Amendment|Fourteenth Amendment|Fifteenth Amendment|Sixteenth Amendment|Seventeenth Amendment|Eighteenth Amendment|Nineteenth Amendment|Twentieth Amendment|Twenty-First Amendment|Twenty-Second Amendment|Twenty-Third Amendment|Twenty-Fourth Amendment|Twenty-Fifth Amendment|Twenty-Sixth Amendment|Twenty-Seventh Amendment)\b',
            'PERSON': r'\b(?:[A-Z][a-z]+ [A-Z][a-z]+)\b',
            'LOCATION': r'\b(?:United States|USA|US|America|China|Russia|Iran|North Korea|Syria|Afghanistan|Iraq|Pakistan|India|Israel|Palestine|Ukraine|Belarus|Venezuela|Cuba|Myanmar|Hong Kong|Taiwan|Tibet|Xinjiang|Kashmir|Crimea|Donbas|Luhansk|Donetsk|Kherson|Zaporizhzhia|Mariupol|Kharkiv|Kyiv|Kiev|Lviv|Odesa|Dnipro|Zaporizhia|Kryvyi Rih|Mykolaiv|Sevastopol|Simferopol|Yalta|Kerch|Feodosia|Yevpatoria|Bakhchysarai|Dzhankoi|Armyansk|Krasnoperekopsk|Saky|Chornomorske|Sudak|Alushta|Gurzuf|Livadia|Massandra|Nikita|Oreanda|Simeiz|Foros|Balaklava|Inkerman|Cossack Bay|Kamyshovaya Bay|Kazachya Bay|Kruglaya Bay|Laspi Bay|Omega Bay|Quarantine Bay|Round Bay|Streletskaya Bay|Yuzhnaya Bay|Aya Bay|Blue Bay|Cape Aya|Cape Fiolent|Cape Sarych|Ai-Petri|Chatyr-Dag|Demerdzhi|Karadag|Roman-Kosh|Babugan-yayla|Chatyr-Dag|Dolgorukovskaya yayla|Karabi-yayla|Nikitskaya yayla|Yalta yayla|Alushta|Bakhchysarai|Belogorsk|Dzhankoi|Evpatoria|Feodosia|Kerch|Krasnoperekopsk|Saki|Sevastopol|Simferopol|Sudak|Yalta|Armyansk|Chornomorske|Inkerman|Koktebel|Livadia|Massandra|Nikita|Oreanda|Partenit|Simeiz|Foros|Gurzuf|Alupka|Gaspra|Koreiz|Miskhor|Mukhalatka|Opolznevoye|Sanatornoye|Simeiz|Ponizovka|Kurpaty|Malorechenskoye|Morskoe|Novy Svet|Ordzhonikidze|Planerskoye|Popovka|Primorsky|Rybachye|Shchelkino|Sokolnoye|Solnechnogorskoe|Stepnoye|Sudak|Uyutnoye|Vilino|Vladislavovka|Zaozernoe|Zolotoe Pole|Zuya|Belogorsk|Bilohirsk|Zuya|Nyzhnohirskyi|Sovetskyi|Kirovskyi|Lenine|Shchyolkino|Bagherovo|Vladislavovka|Yakovenkovo|Marfivka|Novoselivka|Lenine|Shchyolkino|Bagherovo|Vladislavovka|Yakovenkovo|Marfivka|Novoselivka)\b',
            'TECHNOLOGY': r'\b(?:Windows|Linux|macOS|iOS|Android|Chrome|Firefox|Safari|Edge|Internet Explorer|Opera|Brave|Tor|VPN|SSH|SSL|TLS|HTTPS|HTTP|FTP|SMTP|DNS|TCP|UDP|IP|IPv4|IPv6|WiFi|Bluetooth|5G|4G|LTE|3G|2G|NFC|GPS|USB|HDMI|Ethernet|API|REST|SOAP|JSON|XML|SQL|NoSQL|MongoDB|MySQL|PostgreSQL|Redis|Docker|Kubernetes|AWS|Azure|GCP|GitHub|GitLab|Jenkins|Terraform|Ansible|Python|Java|JavaScript|C++|C#|Go|Rust|Ruby|PHP|Swift|Kotlin|TypeScript|React|Angular|Vue|Node.js|Express|Django|Flask|Spring|Laravel|Rails|ASP.NET|.NET|Unity|Unreal|Godot|Blender|Photoshop|Illustrator|Premiere|After Effects|Final Cut|Logic Pro|Pro Tools|Ableton|FL Studio|Cubase|Reaper|Studio One|Reason|Bitwig|Maschine|Kontakt|Omnisphere|Serum|Massive|Sylenth1|Nexus|Spire|Diva|Repro|Monark|Reaktor|Battery|Addictive Drums|Superior Drummer|EZdrummer|Groove Agent|BFD|Steven Slate Drums|XLN Audio|Toontrack|FXpansion|Native Instruments|Spectrasonics|Lennar Digital|Reveal Sound|u-he|Arturia|Moog|Roland|Korg|Yamaha|Novation|Akai|M-Audio|Focusrite|PreSonus|Steinberg|Avid|Universal Audio|RME|Apogee|Antelope|Lynx|Metric Halo|MOTU|Zoom|Tascam|Behringer|Mackie|Allen & Heath|Soundcraft|Midas|DiGiCo|SSL|Neve|API|Chandler|Manley|Tube-Tech|Empirical Labs|Eventide|Lexicon|TC Electronic|Bricasti|Strymon|Chase Bliss|Empress|Source Audio|Meris|Red Panda|Cooper FX|Death By Audio|EHX|Boss|Ibanez|MXR|Way Huge|Dunlop|Wampler|JHS|Walrus Audio|Earthquaker Devices|Old Blood Noise Endeavors|Zvex|Catalinbread|Caroline Guitar Company|Fairfield Circuitry|Montreal Assembly|Hologram Electronics|Industrialectric|Knobs|That Pedal Show|JHS Show|Reverb|Sweetwater|Guitar Center|Sam Ash|Musicians Friend|Thomann|Andertons|PMT Music|Gear4Music|DV247|Bax Music|Music Store|Kirstein|Session|Muziker|Woodbrass|Star's Music|Sonovente|Keymusic|Musicstore|Gear4music|Andertons Music|PMT Online|DV247|Bax Music|Music Store Professional|Kirstein Music|Session Music|Muziker|Woodbrass|Star's Music|Sonovente|Keymusic|Musicstore Professional)\b'
        }
        
        for entity_type, pattern in entity_patterns.items():
            matches = re.finditer(pattern, text, re.IGNORECASE)
            for match in matches:
                entities.append({
                    'text': match.group(),
                    'type': entity_type,
                    'confidence': 0.8,
                    'start': match.start(),
                    'end': match.end()
                })
        
        return entities
    
    def extract_iocs(self, text: str) -> List[Dict[str, Any]]:
        """Extract Indicators of Compromise (IOCs) from text"""
        iocs = []
        
        for ioc_type, pattern in self.ioc_patterns.items():
            matches = re.finditer(pattern, text, re.IGNORECASE)
            for match in matches:
                ioc_value = match.group()
                
                # Validate and clean IOC
                if self._validate_ioc(ioc_type, ioc_value):
                    iocs.append({
                        'type': ioc_type,
                        'value': ioc_value,
                        'confidence': self._assess_ioc_confidence(ioc_type, ioc_value),
                        'context': self._get_context(text, match.start(), match.end()),
                        'first_seen': datetime.utcnow().isoformat()
                    })
        
        return iocs
    
    def _validate_ioc(self, ioc_type: str, value: str) -> bool:
        """Validate IOC value"""
        if ioc_type == 'ip_address':
            parts = value.split('.')
            if len(parts) != 4:
                return False
            try:
                return all(0 <= int(part) <= 255 for part in parts)
            except ValueError:
                return False
        elif ioc_type == 'domain':
            # Basic domain validation
            return '.' in value and len(value) > 3 and not value.startswith('.')
        elif ioc_type in ['md5', 'sha1', 'sha256']:
            # Hash validation
            expected_lengths = {'md5': 32, 'sha1': 40, 'sha256': 64}
            return len(value) == expected_lengths[ioc_type] and all(c in '0123456789abcdefABCDEF' for c in value)
        
        return True
    
    def _assess_ioc_confidence(self, ioc_type: str, value: str) -> float:
        """Assess confidence level of IOC"""
        base_confidence = 0.7
        
        # Adjust confidence based on IOC type and characteristics
        if ioc_type in ['md5', 'sha1', 'sha256']:
            base_confidence = 0.9  # Hashes are usually reliable
        elif ioc_type == 'ip_address':
            # Check if it's a private IP
            if value.startswith(('192.168.', '10.', '172.')):
                base_confidence = 0.3
        elif ioc_type == 'domain':
            # Check for suspicious characteristics
            if len(value) > 20 or any(char.isdigit() for char in value.split('.')[0]):
                base_confidence = 0.8
        
        return base_confidence
    
    def _get_context(self, text: str, start: int, end: int, context_size: int = 50) -> str:
        """Get context around an IOC"""
        context_start = max(0, start - context_size)
        context_end = min(len(text), end + context_size)
        return text[context_start:context_end].strip()
    
    def identify_attack_techniques(self, text: str) -> List[Dict[str, Any]]:
        """Identify MITRE ATT&CK techniques mentioned in text"""
        text_lower = text.lower()
        techniques = []
        
        for category, technique_list in self.attack_techniques.items():
            for technique in technique_list:
                if technique.lower() in text_lower:
                    techniques.append({
                        'technique': technique,
                        'category': category,
                        'confidence': 0.8
                    })
        
        return techniques
    
    def identify_malware_families(self, text: str) -> List[Dict[str, Any]]:
        """Identify malware families mentioned in text"""
        text_lower = text.lower()
        families = []
        
        for family in self.malware_families:
            if family.lower() in text_lower:
                families.append({
                    'family': family,
                    'confidence': 0.9
                })
        
        return families
    
    def analyze_sentiment(self, text: str) -> float:
        """Analyze sentiment of the text"""
        try:
            blob = TextBlob(text)
            return blob.sentiment.polarity
        except Exception:
            return 0.0
    
    def generate_tags(self, text: str, threat_type: str, entities: List[Dict], iocs: List[Dict]) -> List[str]:
        """Generate relevant tags for the intelligence item"""
        tags = set()
        
        # Add threat type
        if threat_type != 'unknown':
            tags.add(threat_type)
        
        # Add entity types
        for entity in entities:
            tags.add(entity['type'].lower())
        
        # Add IOC types
        for ioc in iocs:
            tags.add(f"ioc_{ioc['type']}")
        
        # Add keyword-based tags
        text_lower = text.lower()
        keyword_tags = {
            'ransomware': ['ransomware', 'crypto locker', 'file encryption'],
            'apt': ['apt', 'advanced persistent threat', 'nation state'],
            'botnet': ['botnet', 'command and control', 'c2', 'c&c'],
            'phishing': ['phishing', 'credential harvesting', 'fake login'],
            'vulnerability': ['vulnerability', 'exploit', 'cve', 'zero-day'],
            'cryptocurrency': ['bitcoin', 'cryptocurrency', 'wallet', 'mining'],
            'mobile': ['android', 'ios', 'mobile', 'smartphone'],
            'cloud': ['aws', 'azure', 'gcp', 'cloud', 'saas'],
            'iot': ['iot', 'internet of things', 'smart device', 'connected device']
        }
        
        for tag, keywords in keyword_tags.items():
            if any(keyword in text_lower for keyword in keywords):
                tags.add(tag)
        
        return list(tags)
    
    def should_generate_alert(self, analysis: Dict[str, Any]) -> Tuple[bool, str, str]:
        """Determine if an alert should be generated"""
        threat_type = analysis.get('threat_type', 'unknown')
        severity = analysis.get('severity', 'low')
        confidence = analysis.get('confidence', 0.0)
        iocs = analysis.get('indicators', [])
        techniques = analysis.get('attack_techniques', [])
        
        # High priority alert conditions
        if severity == 'high' and confidence > 0.7:
            return True, 'high_severity_threat', f"High severity {threat_type} threat detected"
        
        # New IOC alert
        if len(iocs) > 3:
            return True, 'multiple_iocs', f"Multiple IOCs detected: {len(iocs)} indicators"
        
        # APT activity alert
        if threat_type == 'apt' and confidence > 0.6:
            return True, 'apt_activity', "Advanced Persistent Threat activity detected"
        
        # Critical vulnerability alert
        if threat_type == 'vulnerability' and any('zero-day' in str(ioc).lower() for ioc in iocs):
            return True, 'zero_day_vulnerability', "Zero-day vulnerability detected"
        
        # Multiple attack techniques
        if len(techniques) > 2:
            return True, 'multiple_techniques', f"Multiple attack techniques identified: {len(techniques)}"
        
        return False, '', ''
    
    def get_sample_feeds(self) -> List[Dict[str, Any]]:
        """Get sample threat intelligence feeds for demonstration"""
        return [
            {
                'name': 'CISA Cybersecurity Advisories',
                'url': 'https://www.cisa.gov/cybersecurity-advisories/rss.xml',
                'feed_type': 'rss',
                'description': 'Official cybersecurity advisories from CISA',
                'reliability_score': 0.95,
                'update_frequency': 3600
            },
            {
                'name': 'US-CERT Alerts',
                'url': 'https://www.us-cert.gov/ncas/alerts.xml',
                'feed_type': 'rss',
                'description': 'Security alerts from US-CERT',
                'reliability_score': 0.9,
                'update_frequency': 1800
            },
            {
                'name': 'SANS Internet Storm Center',
                'url': 'https://isc.sans.edu/rssfeed.xml',
                'feed_type': 'rss',
                'description': 'Internet security threat intelligence',
                'reliability_score': 0.85,
                'update_frequency': 3600
            },
            {
                'name': 'Krebs on Security',
                'url': 'https://krebsonsecurity.com/feed/',
                'feed_type': 'rss',
                'description': 'Cybersecurity news and analysis',
                'reliability_score': 0.8,
                'update_frequency': 7200
            },
            {
                'name': 'Threatpost',
                'url': 'https://threatpost.com/feed/',
                'feed_type': 'rss',
                'description': 'Cybersecurity news and threat intelligence',
                'reliability_score': 0.75,
                'update_frequency': 3600
            }
        ]

