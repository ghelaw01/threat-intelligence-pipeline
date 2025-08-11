from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import json

db = SQLAlchemy()

class ThreatFeed(db.Model):
    __tablename__ = 'threat_feeds'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), nullable=False)
    url = db.Column(db.String(500), nullable=False)
    feed_type = db.Column(db.String(100), nullable=False)  # rss, json, xml, api
    description = db.Column(db.Text)
    is_active = db.Column(db.Boolean, default=True)
    last_updated = db.Column(db.DateTime)
    update_frequency = db.Column(db.Integer, default=3600)  # seconds
    reliability_score = db.Column(db.Float, default=0.5)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'url': self.url,
            'feed_type': self.feed_type,
            'description': self.description,
            'is_active': self.is_active,
            'last_updated': self.last_updated.isoformat() if self.last_updated else None,
            'update_frequency': self.update_frequency,
            'reliability_score': self.reliability_score,
            'created_at': self.created_at.isoformat() if self.created_at else None
        }

class ThreatIntelligence(db.Model):
    __tablename__ = 'threat_intelligence'
    
    id = db.Column(db.Integer, primary_key=True)
    feed_id = db.Column(db.Integer, db.ForeignKey('threat_feeds.id'), nullable=False)
    
    # Content
    title = db.Column(db.String(500), nullable=False)
    description = db.Column(db.Text)
    content = db.Column(db.Text)
    source_url = db.Column(db.String(500))
    
    # Classification
    threat_type = db.Column(db.String(100))  # malware, phishing, vulnerability, etc.
    severity = db.Column(db.String(20))  # low, medium, high, critical
    confidence = db.Column(db.Float)  # 0.0 to 1.0
    
    # Analysis
    entities = db.Column(db.Text)  # JSON string
    indicators = db.Column(db.Text)  # JSON string (IOCs)
    tags = db.Column(db.Text)  # JSON string
    sentiment_score = db.Column(db.Float)
    
    # Metadata
    published_date = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    processed_at = db.Column(db.DateTime)
    is_processed = db.Column(db.Boolean, default=False)
    
    # Relationships
    feed = db.relationship('ThreatFeed', backref='intelligence_items')
    
    def to_dict(self):
        return {
            'id': self.id,
            'feed_id': self.feed_id,
            'title': self.title,
            'description': self.description,
            'content': self.content[:500] + '...' if self.content and len(self.content) > 500 else self.content,
            'source_url': self.source_url,
            'threat_type': self.threat_type,
            'severity': self.severity,
            'confidence': self.confidence,
            'entities': json.loads(self.entities) if self.entities else [],
            'indicators': json.loads(self.indicators) if self.indicators else [],
            'tags': json.loads(self.tags) if self.tags else [],
            'sentiment_score': self.sentiment_score,
            'published_date': self.published_date.isoformat() if self.published_date else None,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'processed_at': self.processed_at.isoformat() if self.processed_at else None,
            'is_processed': self.is_processed,
            'feed_name': self.feed.name if self.feed else None
        }

class IOC(db.Model):
    __tablename__ = 'iocs'
    
    id = db.Column(db.Integer, primary_key=True)
    intelligence_id = db.Column(db.Integer, db.ForeignKey('threat_intelligence.id'), nullable=False)
    
    # IOC Details
    ioc_type = db.Column(db.String(50), nullable=False)  # ip, domain, hash, url, email
    value = db.Column(db.String(500), nullable=False)
    description = db.Column(db.Text)
    
    # Classification
    threat_type = db.Column(db.String(100))
    malware_family = db.Column(db.String(100))
    confidence = db.Column(db.Float)
    
    # Status
    is_active = db.Column(db.Boolean, default=True)
    first_seen = db.Column(db.DateTime, default=datetime.utcnow)
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)
    
    # Relationships
    intelligence = db.relationship('ThreatIntelligence', backref='iocs')
    
    def to_dict(self):
        return {
            'id': self.id,
            'intelligence_id': self.intelligence_id,
            'ioc_type': self.ioc_type,
            'value': self.value,
            'description': self.description,
            'threat_type': self.threat_type,
            'malware_family': self.malware_family,
            'confidence': self.confidence,
            'is_active': self.is_active,
            'first_seen': self.first_seen.isoformat() if self.first_seen else None,
            'last_seen': self.last_seen.isoformat() if self.last_seen else None
        }

class ThreatActor(db.Model):
    __tablename__ = 'threat_actors'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), nullable=False)
    aliases = db.Column(db.Text)  # JSON string
    description = db.Column(db.Text)
    
    # Classification
    actor_type = db.Column(db.String(100))  # apt, cybercriminal, hacktivist, etc.
    sophistication = db.Column(db.String(50))  # low, medium, high, expert
    motivation = db.Column(db.String(100))  # financial, espionage, ideology, etc.
    
    # Geographic
    origin_country = db.Column(db.String(100))
    target_countries = db.Column(db.Text)  # JSON string
    target_sectors = db.Column(db.Text)  # JSON string
    
    # Activity
    first_observed = db.Column(db.DateTime)
    last_activity = db.Column(db.DateTime)
    is_active = db.Column(db.Boolean, default=True)
    
    # Metadata
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'aliases': json.loads(self.aliases) if self.aliases else [],
            'description': self.description,
            'actor_type': self.actor_type,
            'sophistication': self.sophistication,
            'motivation': self.motivation,
            'origin_country': self.origin_country,
            'target_countries': json.loads(self.target_countries) if self.target_countries else [],
            'target_sectors': json.loads(self.target_sectors) if self.target_sectors else [],
            'first_observed': self.first_observed.isoformat() if self.first_observed else None,
            'last_activity': self.last_activity.isoformat() if self.last_activity else None,
            'is_active': self.is_active,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None
        }

class Campaign(db.Model):
    __tablename__ = 'campaigns'
    
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    
    # Attribution
    threat_actor_id = db.Column(db.Integer, db.ForeignKey('threat_actors.id'))
    
    # Timeline
    start_date = db.Column(db.DateTime)
    end_date = db.Column(db.DateTime)
    is_active = db.Column(db.Boolean, default=True)
    
    # Targeting
    target_sectors = db.Column(db.Text)  # JSON string
    target_countries = db.Column(db.Text)  # JSON string
    target_technologies = db.Column(db.Text)  # JSON string
    
    # TTPs
    attack_vectors = db.Column(db.Text)  # JSON string
    malware_families = db.Column(db.Text)  # JSON string
    techniques = db.Column(db.Text)  # JSON string (MITRE ATT&CK)
    
    # Metadata
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Relationships
    threat_actor = db.relationship('ThreatActor', backref='campaigns')
    
    def to_dict(self):
        return {
            'id': self.id,
            'name': self.name,
            'description': self.description,
            'threat_actor_id': self.threat_actor_id,
            'threat_actor_name': self.threat_actor.name if self.threat_actor else None,
            'start_date': self.start_date.isoformat() if self.start_date else None,
            'end_date': self.end_date.isoformat() if self.end_date else None,
            'is_active': self.is_active,
            'target_sectors': json.loads(self.target_sectors) if self.target_sectors else [],
            'target_countries': json.loads(self.target_countries) if self.target_countries else [],
            'target_technologies': json.loads(self.target_technologies) if self.target_technologies else [],
            'attack_vectors': json.loads(self.attack_vectors) if self.attack_vectors else [],
            'malware_families': json.loads(self.malware_families) if self.malware_families else [],
            'techniques': json.loads(self.techniques) if self.techniques else [],
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None
        }

class Alert(db.Model):
    __tablename__ = 'alerts'
    
    id = db.Column(db.Integer, primary_key=True)
    intelligence_id = db.Column(db.Integer, db.ForeignKey('threat_intelligence.id'), nullable=False)
    
    # Alert Details
    alert_type = db.Column(db.String(100), nullable=False)  # high_severity, new_ioc, campaign_activity
    title = db.Column(db.String(500), nullable=False)
    description = db.Column(db.Text)
    severity = db.Column(db.String(20), nullable=False)  # low, medium, high, critical
    
    # Status
    status = db.Column(db.String(50), default='open')  # open, investigating, resolved, false_positive
    assigned_to = db.Column(db.String(255))
    
    # Metadata
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    resolved_at = db.Column(db.DateTime)
    
    # Relationships
    intelligence = db.relationship('ThreatIntelligence', backref='alerts')
    
    def to_dict(self):
        return {
            'id': self.id,
            'intelligence_id': self.intelligence_id,
            'alert_type': self.alert_type,
            'title': self.title,
            'description': self.description,
            'severity': self.severity,
            'status': self.status,
            'assigned_to': self.assigned_to,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
            'resolved_at': self.resolved_at.isoformat() if self.resolved_at else None,
            'intelligence_title': self.intelligence.title if self.intelligence else None
        }

