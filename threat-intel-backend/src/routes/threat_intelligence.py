from flask import Blueprint, jsonify, request
from flask_cors import cross_origin
from flask_socketio import emit
import json
import asyncio
import threading
import time
from datetime import datetime, timedelta
from src.models.threat_intelligence import ThreatFeed, ThreatIntelligence, IOC, ThreatActor, Campaign, Alert, db
from src.utils.threat_processor import ThreatIntelligenceProcessor

threat_bp = Blueprint('threat', __name__)

# Initialize threat processor
processor = ThreatIntelligenceProcessor()

# Global variables for real-time processing
processing_active = False
processing_thread = None

@threat_bp.route('/feeds', methods=['GET'])
@cross_origin()
def get_feeds():
    """
    Get all threat intelligence feeds
    """
    try:
        feeds = ThreatFeed.query.all()
        return jsonify([feed.to_dict() for feed in feeds])
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/feeds', methods=['POST'])
@cross_origin()
def create_feed():
    """
    Create new threat intelligence feed
    """
    try:
        data = request.json
        
        feed = ThreatFeed(
            name=data['name'],
            url=data['url'],
            feed_type=data.get('feed_type', 'rss'),
            description=data.get('description', ''),
            update_frequency=data.get('update_frequency', 3600),
            reliability_score=data.get('reliability_score', 0.5)
        )
        
        db.session.add(feed)
        db.session.commit()
        
        return jsonify(feed.to_dict()), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/feeds/<int:feed_id>', methods=['PUT'])
@cross_origin()
def update_feed(feed_id):
    """
    Update threat intelligence feed
    """
    try:
        feed = ThreatFeed.query.get_or_404(feed_id)
        data = request.json
        
        feed.name = data.get('name', feed.name)
        feed.url = data.get('url', feed.url)
        feed.feed_type = data.get('feed_type', feed.feed_type)
        feed.description = data.get('description', feed.description)
        feed.is_active = data.get('is_active', feed.is_active)
        feed.update_frequency = data.get('update_frequency', feed.update_frequency)
        feed.reliability_score = data.get('reliability_score', feed.reliability_score)
        
        db.session.commit()
        
        return jsonify(feed.to_dict())
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/feeds/<int:feed_id>', methods=['DELETE'])
@cross_origin()
def delete_feed(feed_id):
    """
    Delete threat intelligence feed
    """
    try:
        feed = ThreatFeed.query.get_or_404(feed_id)
        db.session.delete(feed)
        db.session.commit()
        
        return jsonify({'message': 'Feed deleted successfully'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/feeds/sample', methods=['POST'])
@cross_origin()
def create_sample_feeds():
    """
    Create sample threat intelligence feeds
    """
    try:
        sample_feeds = processor.get_sample_feeds()
        
        for feed_data in sample_feeds:
            # Check if feed already exists
            existing_feed = ThreatFeed.query.filter_by(url=feed_data['url']).first()
            if not existing_feed:
                feed = ThreatFeed(
                    name=feed_data['name'],
                    url=feed_data['url'],
                    feed_type=feed_data['feed_type'],
                    description=feed_data['description'],
                    reliability_score=feed_data['reliability_score'],
                    update_frequency=feed_data['update_frequency']
                )
                db.session.add(feed)
        
        db.session.commit()
        
        feeds = ThreatFeed.query.all()
        return jsonify({
            'message': 'Sample feeds created successfully',
            'feeds': [feed.to_dict() for feed in feeds]
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/feeds/<int:feed_id>/process', methods=['POST'])
@cross_origin()
def process_feed(feed_id):
    """
    Process specific threat intelligence feed
    """
    try:
        feed = ThreatFeed.query.get_or_404(feed_id)
        
        # Process feed asynchronously
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        
        items = loop.run_until_complete(processor.process_feed(feed.url, feed.feed_type))
        
        processed_count = 0
        for item in items:
            # Check if item already exists
            existing_item = ThreatIntelligence.query.filter_by(
                feed_id=feed.id,
                title=item['title']
            ).first()
            
            if not existing_item:
                # Analyze content
                analysis = processor.analyze_content(
                    item.get('content', ''),
                    item.get('title', ''),
                    item.get('description', '')
                )
                
                # Create intelligence item
                intelligence = ThreatIntelligence(
                    feed_id=feed.id,
                    title=item['title'],
                    description=item['description'],
                    content=item['content'],
                    source_url=item['source_url'],
                    threat_type=analysis.get('threat_type'),
                    severity=analysis.get('severity'),
                    confidence=analysis.get('confidence'),
                    entities=json.dumps(analysis.get('entities', [])),
                    indicators=json.dumps(analysis.get('indicators', [])),
                    tags=json.dumps(analysis.get('tags', [])),
                    sentiment_score=analysis.get('sentiment_score'),
                    published_date=item['published_date'],
                    processed_at=datetime.utcnow(),
                    is_processed=True
                )
                
                db.session.add(intelligence)
                db.session.flush()  # Get the ID
                
                # Create IOCs
                for ioc_data in analysis.get('indicators', []):
                    ioc = IOC(
                        intelligence_id=intelligence.id,
                        ioc_type=ioc_data['type'],
                        value=ioc_data['value'],
                        confidence=ioc_data['confidence'],
                        threat_type=analysis.get('threat_type')
                    )
                    db.session.add(ioc)
                
                # Check if alert should be generated
                should_alert, alert_type, alert_title = processor.should_generate_alert(analysis)
                if should_alert:
                    alert = Alert(
                        intelligence_id=intelligence.id,
                        alert_type=alert_type,
                        title=alert_title,
                        description=f"Alert generated for {intelligence.title}",
                        severity=analysis.get('severity', 'medium')
                    )
                    db.session.add(alert)
                
                processed_count += 1
        
        # Update feed last_updated timestamp
        feed.last_updated = datetime.utcnow()
        db.session.commit()
        
        return jsonify({
            'message': f'Processed {processed_count} new items from feed',
            'feed_name': feed.name,
            'total_items': len(items),
            'new_items': processed_count
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/intelligence', methods=['GET'])
@cross_origin()
def get_intelligence():
    """
    Get threat intelligence items
    """
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 20, type=int)
        threat_type = request.args.get('threat_type')
        severity = request.args.get('severity')
        
        query = ThreatIntelligence.query
        
        if threat_type:
            query = query.filter(ThreatIntelligence.threat_type == threat_type)
        if severity:
            query = query.filter(ThreatIntelligence.severity == severity)
        
        intelligence = query.order_by(
            ThreatIntelligence.created_at.desc()
        ).paginate(
            page=page,
            per_page=per_page,
            error_out=False
        )
        
        return jsonify({
            'intelligence': [item.to_dict() for item in intelligence.items],
            'total': intelligence.total,
            'pages': intelligence.pages,
            'current_page': page,
            'per_page': per_page
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/intelligence/<int:intel_id>', methods=['GET'])
@cross_origin()
def get_intelligence_item(intel_id):
    """
    Get specific threat intelligence item
    """
    try:
        intelligence = ThreatIntelligence.query.get_or_404(intel_id)
        
        # Get related IOCs
        iocs = IOC.query.filter_by(intelligence_id=intel_id).all()
        
        result = intelligence.to_dict()
        result['iocs'] = [ioc.to_dict() for ioc in iocs]
        
        return jsonify(result)
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/intelligence/analyze', methods=['POST'])
@cross_origin()
def analyze_intelligence():
    """
    Analyze raw threat intelligence content
    """
    try:
        data = request.json
        content = data.get('content', '')
        title = data.get('title', '')
        description = data.get('description', '')
        
        if not content and not title and not description:
            return jsonify({'error': 'No content provided for analysis'}), 400
        
        # Perform analysis
        analysis = processor.analyze_content(content, title, description)
        
        return jsonify(analysis)
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/iocs', methods=['GET'])
@cross_origin()
def get_iocs():
    """
    Get Indicators of Compromise
    """
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 50, type=int)
        ioc_type = request.args.get('type')
        
        query = IOC.query
        
        if ioc_type:
            query = query.filter(IOC.ioc_type == ioc_type)
        
        iocs = query.order_by(
            IOC.first_seen.desc()
        ).paginate(
            page=page,
            per_page=per_page,
            error_out=False
        )
        
        return jsonify({
            'iocs': [ioc.to_dict() for ioc in iocs.items],
            'total': iocs.total,
            'pages': iocs.pages,
            'current_page': page,
            'per_page': per_page
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/iocs/search', methods=['POST'])
@cross_origin()
def search_iocs():
    """
    Search IOCs by value or type
    """
    try:
        data = request.json
        search_term = data.get('search_term', '').strip()
        
        if not search_term:
            return jsonify({'error': 'Search term is required'}), 400
        
        iocs = IOC.query.filter(
            db.or_(
                IOC.value.contains(search_term),
                IOC.ioc_type.contains(search_term),
                IOC.threat_type.contains(search_term)
            )
        ).order_by(IOC.first_seen.desc()).limit(100).all()
        
        return jsonify({
            'search_term': search_term,
            'iocs': [ioc.to_dict() for ioc in iocs],
            'count': len(iocs)
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/alerts', methods=['GET'])
@cross_origin()
def get_alerts():
    """
    Get threat intelligence alerts
    """
    try:
        page = request.args.get('page', 1, type=int)
        per_page = request.args.get('per_page', 20, type=int)
        status = request.args.get('status')
        severity = request.args.get('severity')
        
        query = Alert.query
        
        if status:
            query = query.filter(Alert.status == status)
        if severity:
            query = query.filter(Alert.severity == severity)
        
        alerts = query.order_by(
            Alert.created_at.desc()
        ).paginate(
            page=page,
            per_page=per_page,
            error_out=False
        )
        
        return jsonify({
            'alerts': [alert.to_dict() for alert in alerts.items],
            'total': alerts.total,
            'pages': alerts.pages,
            'current_page': page,
            'per_page': per_page
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/alerts/<int:alert_id>/status', methods=['PUT'])
@cross_origin()
def update_alert_status(alert_id):
    """
    Update alert status
    """
    try:
        alert = Alert.query.get_or_404(alert_id)
        data = request.json
        
        alert.status = data.get('status', alert.status)
        alert.assigned_to = data.get('assigned_to', alert.assigned_to)
        
        if alert.status == 'resolved':
            alert.resolved_at = datetime.utcnow()
        
        db.session.commit()
        
        return jsonify(alert.to_dict())
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/statistics', methods=['GET'])
@cross_origin()
def get_statistics():
    """
    Get threat intelligence statistics
    """
    try:
        # Basic counts
        total_feeds = ThreatFeed.query.count()
        active_feeds = ThreatFeed.query.filter_by(is_active=True).count()
        total_intelligence = ThreatIntelligence.query.count()
        total_iocs = IOC.query.count()
        total_alerts = Alert.query.count()
        open_alerts = Alert.query.filter_by(status='open').count()
        
        # Threat type distribution
        threat_types = db.session.query(
            ThreatIntelligence.threat_type,
            db.func.count(ThreatIntelligence.id)
        ).group_by(ThreatIntelligence.threat_type).all()
        
        # Severity distribution
        severities = db.session.query(
            ThreatIntelligence.severity,
            db.func.count(ThreatIntelligence.id)
        ).group_by(ThreatIntelligence.severity).all()
        
        # IOC type distribution
        ioc_types = db.session.query(
            IOC.ioc_type,
            db.func.count(IOC.id)
        ).group_by(IOC.ioc_type).all()
        
        # Recent activity (last 24 hours)
        yesterday = datetime.utcnow() - timedelta(days=1)
        recent_intelligence = ThreatIntelligence.query.filter(
            ThreatIntelligence.created_at >= yesterday
        ).count()
        recent_alerts = Alert.query.filter(
            Alert.created_at >= yesterday
        ).count()
        
        # Feed performance
        feed_stats = []
        feeds = ThreatFeed.query.filter_by(is_active=True).all()
        for feed in feeds:
            intel_count = ThreatIntelligence.query.filter_by(feed_id=feed.id).count()
            last_update = feed.last_updated.isoformat() if feed.last_updated else None
            feed_stats.append({
                'name': feed.name,
                'intelligence_count': intel_count,
                'last_updated': last_update,
                'reliability_score': feed.reliability_score
            })
        
        return jsonify({
            'overview': {
                'total_feeds': total_feeds,
                'active_feeds': active_feeds,
                'total_intelligence': total_intelligence,
                'total_iocs': total_iocs,
                'total_alerts': total_alerts,
                'open_alerts': open_alerts,
                'recent_intelligence_24h': recent_intelligence,
                'recent_alerts_24h': recent_alerts
            },
            'threat_type_distribution': [
                {'threat_type': tt, 'count': count}
                for tt, count in threat_types
            ],
            'severity_distribution': [
                {'severity': sev, 'count': count}
                for sev, count in severities
            ],
            'ioc_type_distribution': [
                {'ioc_type': ioc_type, 'count': count}
                for ioc_type, count in ioc_types
            ],
            'feed_performance': feed_stats
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/processing/start', methods=['POST'])
@cross_origin()
def start_processing():
    """
    Start real-time threat intelligence processing
    """
    global processing_active, processing_thread
    
    try:
        if processing_active:
            return jsonify({'message': 'Processing already active'})
        
        processing_active = True
        processing_thread = threading.Thread(target=continuous_processing)
        processing_thread.daemon = True
        processing_thread.start()
        
        return jsonify({'message': 'Real-time processing started'})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/processing/stop', methods=['POST'])
@cross_origin()
def stop_processing():
    """
    Stop real-time threat intelligence processing
    """
    global processing_active
    
    try:
        processing_active = False
        return jsonify({'message': 'Real-time processing stopped'})
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@threat_bp.route('/processing/status', methods=['GET'])
@cross_origin()
def get_processing_status():
    """
    Get processing status
    """
    return jsonify({
        'processing_active': processing_active,
        'last_check': datetime.utcnow().isoformat()
    })

def continuous_processing():
    """
    Continuous processing of threat intelligence feeds
    """
    global processing_active
    
    while processing_active:
        try:
            # Get active feeds
            feeds = ThreatFeed.query.filter_by(is_active=True).all()
            
            for feed in feeds:
                if not processing_active:
                    break
                
                # Check if feed needs updating
                if feed.last_updated:
                    time_since_update = datetime.utcnow() - feed.last_updated
                    if time_since_update.total_seconds() < feed.update_frequency:
                        continue
                
                try:
                    # Process feed
                    loop = asyncio.new_event_loop()
                    asyncio.set_event_loop(loop)
                    
                    items = loop.run_until_complete(processor.process_feed(feed.url, feed.feed_type))
                    
                    new_items = 0
                    for item in items[:5]:  # Limit to 5 items per cycle
                        # Check if item already exists
                        existing_item = ThreatIntelligence.query.filter_by(
                            feed_id=feed.id,
                            title=item['title']
                        ).first()
                        
                        if not existing_item:
                            # Analyze content
                            analysis = processor.analyze_content(
                                item.get('content', ''),
                                item.get('title', ''),
                                item.get('description', '')
                            )
                            
                            # Create intelligence item
                            intelligence = ThreatIntelligence(
                                feed_id=feed.id,
                                title=item['title'],
                                description=item['description'],
                                content=item['content'],
                                source_url=item['source_url'],
                                threat_type=analysis.get('threat_type'),
                                severity=analysis.get('severity'),
                                confidence=analysis.get('confidence'),
                                entities=json.dumps(analysis.get('entities', [])),
                                indicators=json.dumps(analysis.get('indicators', [])),
                                tags=json.dumps(analysis.get('tags', [])),
                                sentiment_score=analysis.get('sentiment_score'),
                                published_date=item['published_date'],
                                processed_at=datetime.utcnow(),
                                is_processed=True
                            )
                            
                            db.session.add(intelligence)
                            db.session.flush()
                            
                            # Create IOCs
                            for ioc_data in analysis.get('indicators', []):
                                ioc = IOC(
                                    intelligence_id=intelligence.id,
                                    ioc_type=ioc_data['type'],
                                    value=ioc_data['value'],
                                    confidence=ioc_data['confidence'],
                                    threat_type=analysis.get('threat_type')
                                )
                                db.session.add(ioc)
                            
                            # Check if alert should be generated
                            should_alert, alert_type, alert_title = processor.should_generate_alert(analysis)
                            if should_alert:
                                alert = Alert(
                                    intelligence_id=intelligence.id,
                                    alert_type=alert_type,
                                    title=alert_title,
                                    description=f"Alert generated for {intelligence.title}",
                                    severity=analysis.get('severity', 'medium')
                                )
                                db.session.add(alert)
                            
                            new_items += 1
                    
                    # Update feed timestamp
                    feed.last_updated = datetime.utcnow()
                    db.session.commit()
                    
                    if new_items > 0:
                        print(f"Processed {new_items} new items from {feed.name}")
                    
                except Exception as e:
                    print(f"Error processing feed {feed.name}: {str(e)}")
                    db.session.rollback()
            
            # Sleep before next cycle
            time.sleep(60)  # Check every minute
            
        except Exception as e:
            print(f"Error in continuous processing: {str(e)}")
            time.sleep(60)

@threat_bp.route('/sample-intelligence', methods=['GET'])
@cross_origin()
def get_sample_intelligence():
    """
    Get sample threat intelligence for demonstration
    """
    sample_content = """
    THREAT INTELLIGENCE REPORT
    
    Subject: APT29 Cozy Bear Campaign Targeting Government Entities
    Date: January 15, 2024
    Severity: HIGH
    Confidence: 0.9
    
    Executive Summary:
    Advanced Persistent Threat group APT29 (also known as Cozy Bear) has been observed
    conducting a sophisticated spear phishing campaign targeting government entities
    and defense contractors. The campaign utilizes zero-day vulnerabilities in
    Microsoft Exchange servers and deploys custom malware for persistence.
    
    Indicators of Compromise (IOCs):
    - IP Address: 185.159.158.240
    - Domain: secure-gov-portal.com
    - MD5 Hash: 5d41402abc4b2a76b9719d911017c592
    - SHA256 Hash: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
    - Email: admin@secure-gov-portal.com
    
    Attack Techniques (MITRE ATT&CK):
    - T1566.001: Spear Phishing Attachment
    - T1055: Process Injection
    - T1083: File and Directory Discovery
    - T1041: Exfiltration Over C2 Channel
    
    Malware Families:
    - CozyDuke
    - MiniDuke
    - OnionDuke
    
    Recommendations:
    1. Block all traffic to and from the identified IOCs
    2. Scan for the presence of identified file hashes
    3. Monitor for suspicious PowerShell execution
    4. Implement additional email security controls
    5. Update Microsoft Exchange servers immediately
    
    Attribution:
    This campaign is attributed to APT29 (Cozy Bear) with high confidence based on
    TTPs, infrastructure patterns, and code similarities to previous campaigns.
    The group is believed to be sponsored by the Russian Foreign Intelligence Service (SVR).
    
    Timeline:
    - First observed: December 2023
    - Peak activity: January 2024
    - Current status: Ongoing
    
    Affected Sectors:
    - Government
    - Defense
    - Think Tanks
    - NGOs
    
    Geographic Targeting:
    - United States
    - European Union
    - NATO member countries
    
    This intelligence is classified as TLP:AMBER and should be shared only with
    trusted partners and relevant stakeholders.
    """
    
    try:
        # Analyze the sample content
        analysis = processor.analyze_content(sample_content, "APT29 Cozy Bear Campaign", "Government targeting campaign")
        
        return jsonify({
            'sample_content': sample_content,
            'analysis': analysis,
            'note': 'This is sample threat intelligence for demonstration purposes'
        })
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

