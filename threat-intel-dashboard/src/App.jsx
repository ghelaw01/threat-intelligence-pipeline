import React, { useState, useEffect } from 'react'
import { Button } from '@/components/ui/button.jsx'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card.jsx'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs.jsx'
import { Badge } from '@/components/ui/badge.jsx'
import { Progress } from '@/components/ui/progress.jsx'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert.jsx'
import { Textarea } from '@/components/ui/textarea.jsx'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select.jsx'
import { Label } from '@/components/ui/label.jsx'
import { Input } from '@/components/ui/input.jsx'
import { 
  Shield, 
  AlertTriangle, 
  CheckCircle, 
  BarChart3, 
  Activity,
  Zap,
  Globe,
  Users,
  Database,
  Eye,
  TrendingUp,
  FileText,
  Settings,
  Play,
  Pause,
  RefreshCw,
  Search,
  Filter,
  Download,
  Upload,
  Bell,
  Clock,
  MapPin,
  Hash,
  Link,
  Mail,
  Server,
  Cpu,
  HardDrive
} from 'lucide-react'
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, LineChart, Line, PieChart, Pie, Cell, AreaChart, Area } from 'recharts'
import './App.css'

const API_BASE = '/api/threat'

function App() {
  const [activeTab, setActiveTab] = useState('dashboard')
  const [statistics, setStatistics] = useState(null)
  const [intelligence, setIntelligence] = useState([])
  const [feeds, setFeeds] = useState([])
  const [iocs, setIocs] = useState([])
  const [alerts, setAlerts] = useState([])
  const [processingStatus, setProcessingStatus] = useState(false)
  const [loading, setLoading] = useState(false)
  const [searchTerm, setSearchTerm] = useState('')
  const [selectedSeverity, setSelectedSeverity] = useState('')
  const [selectedThreatType, setSelectedThreatType] = useState('')

  useEffect(() => {
    fetchStatistics()
    fetchIntelligence()
    fetchFeeds()
    fetchIOCs()
    fetchAlerts()
    fetchProcessingStatus()
    
    // Set up real-time updates
    const interval = setInterval(() => {
      fetchStatistics()
      fetchAlerts()
      fetchProcessingStatus()
    }, 30000) // Update every 30 seconds
    
    return () => clearInterval(interval)
  }, [])

  const fetchStatistics = async () => {
    try {
      const response = await fetch(`${API_BASE}/statistics`)
      const data = await response.json()
      setStatistics(data)
    } catch (error) {
      console.error('Error fetching statistics:', error)
    }
  }

  const fetchIntelligence = async () => {
    try {
      const params = new URLSearchParams()
      if (selectedThreatType) params.append('threat_type', selectedThreatType)
      if (selectedSeverity) params.append('severity', selectedSeverity)
      
      const response = await fetch(`${API_BASE}/intelligence?${params}`)
      const data = await response.json()
      setIntelligence(data.intelligence || [])
    } catch (error) {
      console.error('Error fetching intelligence:', error)
    }
  }

  const fetchFeeds = async () => {
    try {
      const response = await fetch(`${API_BASE}/feeds`)
      const data = await response.json()
      setFeeds(data)
    } catch (error) {
      console.error('Error fetching feeds:', error)
    }
  }

  const fetchIOCs = async () => {
    try {
      const response = await fetch(`${API_BASE}/iocs`)
      const data = await response.json()
      setIocs(data.iocs || [])
    } catch (error) {
      console.error('Error fetching IOCs:', error)
    }
  }

  const fetchAlerts = async () => {
    try {
      const response = await fetch(`${API_BASE}/alerts`)
      const data = await response.json()
      setAlerts(data.alerts || [])
    } catch (error) {
      console.error('Error fetching alerts:', error)
    }
  }

  const fetchProcessingStatus = async () => {
    try {
      const response = await fetch(`${API_BASE}/processing/status`)
      const data = await response.json()
      setProcessingStatus(data.processing_active)
    } catch (error) {
      console.error('Error fetching processing status:', error)
    }
  }

  const toggleProcessing = async () => {
    setLoading(true)
    try {
      const endpoint = processingStatus ? 'stop' : 'start'
      const response = await fetch(`${API_BASE}/processing/${endpoint}`, {
        method: 'POST'
      })
      
      if (response.ok) {
        setProcessingStatus(!processingStatus)
      }
    } catch (error) {
      console.error('Error toggling processing:', error)
    } finally {
      setLoading(false)
    }
  }

  const createSampleFeeds = async () => {
    setLoading(true)
    try {
      const response = await fetch(`${API_BASE}/feeds/sample`, {
        method: 'POST'
      })
      
      if (response.ok) {
        fetchFeeds()
      }
    } catch (error) {
      console.error('Error creating sample feeds:', error)
    } finally {
      setLoading(false)
    }
  }

  const processFeed = async (feedId) => {
    setLoading(true)
    try {
      const response = await fetch(`${API_BASE}/feeds/${feedId}/process`, {
        method: 'POST'
      })
      
      if (response.ok) {
        fetchIntelligence()
        fetchStatistics()
      }
    } catch (error) {
      console.error('Error processing feed:', error)
    } finally {
      setLoading(false)
    }
  }

  const getSeverityColor = (severity) => {
    switch (severity) {
      case 'low': return 'bg-green-100 text-green-800'
      case 'medium': return 'bg-yellow-100 text-yellow-800'
      case 'high': return 'bg-red-100 text-red-800'
      case 'critical': return 'bg-purple-100 text-purple-800'
      default: return 'bg-gray-100 text-gray-800'
    }
  }

  const getThreatTypeColor = (type) => {
    switch (type) {
      case 'malware': return 'bg-red-100 text-red-800'
      case 'phishing': return 'bg-orange-100 text-orange-800'
      case 'apt': return 'bg-purple-100 text-purple-800'
      case 'vulnerability': return 'bg-blue-100 text-blue-800'
      case 'cybercrime': return 'bg-yellow-100 text-yellow-800'
      default: return 'bg-gray-100 text-gray-800'
    }
  }

  const getIOCIcon = (type) => {
    switch (type) {
      case 'ip_address': return <Server className="h-4 w-4" />
      case 'domain': return <Globe className="h-4 w-4" />
      case 'url': return <Link className="h-4 w-4" />
      case 'email': return <Mail className="h-4 w-4" />
      case 'md5':
      case 'sha1':
      case 'sha256': return <Hash className="h-4 w-4" />
      default: return <FileText className="h-4 w-4" />
    }
  }

  const formatDate = (dateString) => {
    if (!dateString) return 'N/A'
    return new Date(dateString).toLocaleString()
  }

  const COLORS = ['#0088FE', '#00C49F', '#FFBB28', '#FF8042', '#8884D8']

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-50 to-blue-50">
      <div className="container mx-auto px-4 py-8">
        {/* Header */}
        <div className="mb-8">
          <div className="flex items-center justify-between mb-4">
            <div className="flex items-center gap-3">
              <Shield className="h-8 w-8 text-blue-600" />
              <h1 className="text-3xl font-bold text-gray-900">Real-time Threat Intelligence Pipeline</h1>
            </div>
            <div className="flex items-center gap-4">
              <div className="flex items-center gap-2">
                <div className={`w-3 h-3 rounded-full ${processingStatus ? 'bg-green-500 animate-pulse' : 'bg-gray-400'}`}></div>
                <span className="text-sm font-medium">
                  {processingStatus ? 'Processing Active' : 'Processing Stopped'}
                </span>
              </div>
              <Button 
                onClick={toggleProcessing} 
                disabled={loading}
                variant={processingStatus ? "destructive" : "default"}
              >
                {processingStatus ? <Pause className="h-4 w-4 mr-2" /> : <Play className="h-4 w-4 mr-2" />}
                {processingStatus ? 'Stop' : 'Start'} Processing
              </Button>
            </div>
          </div>
          <p className="text-gray-600 text-lg">
            Advanced threat intelligence collection, analysis, and real-time monitoring platform
          </p>
        </div>

        <Tabs value={activeTab} onValueChange={setActiveTab} className="space-y-6">
          <TabsList className="grid w-full grid-cols-6">
            <TabsTrigger value="dashboard" className="flex items-center gap-2">
              <BarChart3 className="h-4 w-4" />
              Dashboard
            </TabsTrigger>
            <TabsTrigger value="intelligence" className="flex items-center gap-2">
              <Eye className="h-4 w-4" />
              Intelligence
            </TabsTrigger>
            <TabsTrigger value="feeds" className="flex items-center gap-2">
              <Activity className="h-4 w-4" />
              Feeds
            </TabsTrigger>
            <TabsTrigger value="iocs" className="flex items-center gap-2">
              <Hash className="h-4 w-4" />
              IOCs
            </TabsTrigger>
            <TabsTrigger value="alerts" className="flex items-center gap-2">
              <Bell className="h-4 w-4" />
              Alerts
            </TabsTrigger>
            <TabsTrigger value="analysis" className="flex items-center gap-2">
              <Cpu className="h-4 w-4" />
              Analysis
            </TabsTrigger>
          </TabsList>

          {/* Dashboard Tab */}
          <TabsContent value="dashboard" className="space-y-6">
            {statistics && (
              <>
                {/* Overview Cards */}
                <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                  <Card>
                    <CardContent className="p-6">
                      <div className="flex items-center justify-between">
                        <div>
                          <p className="text-sm font-medium text-gray-600">Total Intelligence</p>
                          <p className="text-2xl font-bold">{statistics.overview.total_intelligence}</p>
                        </div>
                        <Eye className="h-8 w-8 text-blue-600" />
                      </div>
                    </CardContent>
                  </Card>

                  <Card>
                    <CardContent className="p-6">
                      <div className="flex items-center justify-between">
                        <div>
                          <p className="text-sm font-medium text-gray-600">Active Feeds</p>
                          <p className="text-2xl font-bold">{statistics.overview.active_feeds}</p>
                        </div>
                        <Activity className="h-8 w-8 text-green-600" />
                      </div>
                    </CardContent>
                  </Card>

                  <Card>
                    <CardContent className="p-6">
                      <div className="flex items-center justify-between">
                        <div>
                          <p className="text-sm font-medium text-gray-600">Total IOCs</p>
                          <p className="text-2xl font-bold">{statistics.overview.total_iocs}</p>
                        </div>
                        <Hash className="h-8 w-8 text-orange-600" />
                      </div>
                    </CardContent>
                  </Card>

                  <Card>
                    <CardContent className="p-6">
                      <div className="flex items-center justify-between">
                        <div>
                          <p className="text-sm font-medium text-gray-600">Open Alerts</p>
                          <p className="text-2xl font-bold">{statistics.overview.open_alerts}</p>
                        </div>
                        <AlertTriangle className="h-8 w-8 text-red-600" />
                      </div>
                    </CardContent>
                  </Card>
                </div>

                {/* Charts */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                  {/* Threat Type Distribution */}
                  <Card>
                    <CardHeader>
                      <CardTitle>Threat Type Distribution</CardTitle>
                      <CardDescription>Distribution of threat types in intelligence data</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <ResponsiveContainer width="100%" height={300}>
                        <PieChart>
                          <Pie
                            data={statistics.threat_type_distribution}
                            cx="50%"
                            cy="50%"
                            labelLine={false}
                            label={({ name, percent }) => `${name} ${(percent * 100).toFixed(0)}%`}
                            outerRadius={80}
                            fill="#8884d8"
                            dataKey="count"
                            nameKey="threat_type"
                          >
                            {statistics.threat_type_distribution.map((entry, index) => (
                              <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                            ))}
                          </Pie>
                          <Tooltip />
                        </PieChart>
                      </ResponsiveContainer>
                    </CardContent>
                  </Card>

                  {/* Severity Distribution */}
                  <Card>
                    <CardHeader>
                      <CardTitle>Severity Distribution</CardTitle>
                      <CardDescription>Distribution of threat severity levels</CardDescription>
                    </CardHeader>
                    <CardContent>
                      <ResponsiveContainer width="100%" height={300}>
                        <BarChart data={statistics.severity_distribution}>
                          <CartesianGrid strokeDasharray="3 3" />
                          <XAxis dataKey="severity" />
                          <YAxis />
                          <Tooltip />
                          <Bar dataKey="count" fill="#3b82f6" />
                        </BarChart>
                      </ResponsiveContainer>
                    </CardContent>
                  </Card>
                </div>

                {/* Feed Performance */}
                <Card>
                  <CardHeader>
                    <CardTitle>Feed Performance</CardTitle>
                    <CardDescription>Performance metrics for active threat intelligence feeds</CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className="space-y-4">
                      {statistics.feed_performance.map((feed, index) => (
                        <div key={index} className="flex items-center justify-between p-4 border rounded-lg">
                          <div className="flex-1">
                            <h4 className="font-semibold">{feed.name}</h4>
                            <p className="text-sm text-gray-600">
                              Intelligence Items: {feed.intelligence_count} | 
                              Last Updated: {formatDate(feed.last_updated)}
                            </p>
                          </div>
                          <div className="flex items-center gap-4">
                            <div className="text-right">
                              <p className="text-sm font-medium">Reliability</p>
                              <Progress value={feed.reliability_score * 100} className="w-20" />
                            </div>
                            <Badge variant="outline">
                              {(feed.reliability_score * 100).toFixed(0)}%
                            </Badge>
                          </div>
                        </div>
                      ))}
                    </div>
                  </CardContent>
                </Card>
              </>
            )}
          </TabsContent>

          {/* Intelligence Tab */}
          <TabsContent value="intelligence" className="space-y-6">
            {/* Filters */}
            <Card>
              <CardHeader>
                <CardTitle>Intelligence Filters</CardTitle>
              </CardHeader>
              <CardContent>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div className="space-y-2">
                    <Label>Threat Type</Label>
                    <Select value={selectedThreatType} onValueChange={setSelectedThreatType}>
                      <SelectTrigger>
                        <SelectValue placeholder="All threat types" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="">All threat types</SelectItem>
                        <SelectItem value="malware">Malware</SelectItem>
                        <SelectItem value="phishing">Phishing</SelectItem>
                        <SelectItem value="apt">APT</SelectItem>
                        <SelectItem value="vulnerability">Vulnerability</SelectItem>
                        <SelectItem value="cybercrime">Cybercrime</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  
                  <div className="space-y-2">
                    <Label>Severity</Label>
                    <Select value={selectedSeverity} onValueChange={setSelectedSeverity}>
                      <SelectTrigger>
                        <SelectValue placeholder="All severities" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="">All severities</SelectItem>
                        <SelectItem value="low">Low</SelectItem>
                        <SelectItem value="medium">Medium</SelectItem>
                        <SelectItem value="high">High</SelectItem>
                        <SelectItem value="critical">Critical</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  
                  <div className="flex items-end">
                    <Button onClick={fetchIntelligence} className="w-full">
                      <Filter className="h-4 w-4 mr-2" />
                      Apply Filters
                    </Button>
                  </div>
                </div>
              </CardContent>
            </Card>

            {/* Intelligence Items */}
            <div className="space-y-4">
              {intelligence.map((item) => (
                <Card key={item.id}>
                  <CardHeader>
                    <div className="flex items-start justify-between">
                      <div className="flex-1">
                        <CardTitle className="text-lg">{item.title}</CardTitle>
                        <CardDescription className="mt-2">{item.description}</CardDescription>
                      </div>
                      <div className="flex gap-2">
                        {item.threat_type && (
                          <Badge className={getThreatTypeColor(item.threat_type)}>
                            {item.threat_type}
                          </Badge>
                        )}
                        {item.severity && (
                          <Badge className={getSeverityColor(item.severity)}>
                            {item.severity}
                          </Badge>
                        )}
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-4">
                      <div>
                        <p className="text-sm font-medium text-gray-600">Confidence</p>
                        <Progress value={(item.confidence || 0) * 100} className="mt-1" />
                      </div>
                      <div>
                        <p className="text-sm font-medium text-gray-600">Entities</p>
                        <p className="text-sm">{item.entities?.length || 0} entities</p>
                      </div>
                      <div>
                        <p className="text-sm font-medium text-gray-600">IOCs</p>
                        <p className="text-sm">{item.indicators?.length || 0} indicators</p>
                      </div>
                    </div>
                    
                    {item.tags && item.tags.length > 0 && (
                      <div className="flex flex-wrap gap-2 mb-4">
                        {item.tags.map((tag, index) => (
                          <Badge key={index} variant="outline">{tag}</Badge>
                        ))}
                      </div>
                    )}
                    
                    <div className="text-sm text-gray-600">
                      <p>Published: {formatDate(item.published_date)}</p>
                      <p>Source: {item.feed_name}</p>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>
          </TabsContent>

          {/* Feeds Tab */}
          <TabsContent value="feeds" className="space-y-6">
            <div className="flex justify-between items-center">
              <h2 className="text-2xl font-bold">Threat Intelligence Feeds</h2>
              <Button onClick={createSampleFeeds} disabled={loading}>
                <Upload className="h-4 w-4 mr-2" />
                Create Sample Feeds
              </Button>
            </div>

            <div className="grid grid-cols-1 gap-4">
              {feeds.map((feed) => (
                <Card key={feed.id}>
                  <CardHeader>
                    <div className="flex items-center justify-between">
                      <div>
                        <CardTitle>{feed.name}</CardTitle>
                        <CardDescription>{feed.description}</CardDescription>
                      </div>
                      <div className="flex items-center gap-2">
                        <Badge variant={feed.is_active ? "default" : "secondary"}>
                          {feed.is_active ? "Active" : "Inactive"}
                        </Badge>
                        <Button 
                          size="sm" 
                          onClick={() => processFeed(feed.id)}
                          disabled={loading}
                        >
                          <RefreshCw className="h-4 w-4 mr-2" />
                          Process
                        </Button>
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent>
                    <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                      <div>
                        <p className="text-sm font-medium text-gray-600">Type</p>
                        <p className="text-sm">{feed.feed_type.toUpperCase()}</p>
                      </div>
                      <div>
                        <p className="text-sm font-medium text-gray-600">Reliability</p>
                        <Progress value={feed.reliability_score * 100} className="mt-1" />
                      </div>
                      <div>
                        <p className="text-sm font-medium text-gray-600">Update Frequency</p>
                        <p className="text-sm">{Math.floor(feed.update_frequency / 60)} minutes</p>
                      </div>
                      <div>
                        <p className="text-sm font-medium text-gray-600">Last Updated</p>
                        <p className="text-sm">{formatDate(feed.last_updated)}</p>
                      </div>
                    </div>
                  </CardContent>
                </Card>
              ))}
            </div>
          </TabsContent>

          {/* IOCs Tab */}
          <TabsContent value="iocs" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle>Indicators of Compromise (IOCs)</CardTitle>
                <CardDescription>Latest threat indicators extracted from intelligence feeds</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {iocs.map((ioc) => (
                    <div key={ioc.id} className="flex items-center justify-between p-4 border rounded-lg">
                      <div className="flex items-center gap-4">
                        {getIOCIcon(ioc.ioc_type)}
                        <div>
                          <p className="font-medium">{ioc.value}</p>
                          <p className="text-sm text-gray-600">
                            Type: {ioc.ioc_type} | Confidence: {((ioc.confidence || 0) * 100).toFixed(0)}%
                          </p>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        {ioc.threat_type && (
                          <Badge className={getThreatTypeColor(ioc.threat_type)}>
                            {ioc.threat_type}
                          </Badge>
                        )}
                        <Badge variant="outline">
                          {formatDate(ioc.first_seen)}
                        </Badge>
                      </div>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Alerts Tab */}
          <TabsContent value="alerts" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle>Threat Intelligence Alerts</CardTitle>
                <CardDescription>Real-time alerts generated from threat intelligence analysis</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  {alerts.map((alert) => (
                    <Alert key={alert.id} className={`border-l-4 ${
                      alert.severity === 'high' ? 'border-l-red-500' :
                      alert.severity === 'medium' ? 'border-l-yellow-500' :
                      'border-l-blue-500'
                    }`}>
                      <AlertTriangle className="h-4 w-4" />
                      <AlertTitle className="flex items-center justify-between">
                        <span>{alert.title}</span>
                        <div className="flex gap-2">
                          <Badge className={getSeverityColor(alert.severity)}>
                            {alert.severity}
                          </Badge>
                          <Badge variant="outline">{alert.status}</Badge>
                        </div>
                      </AlertTitle>
                      <AlertDescription>
                        <p className="mb-2">{alert.description}</p>
                        <div className="text-xs text-gray-500">
                          Created: {formatDate(alert.created_at)} | 
                          Type: {alert.alert_type}
                        </div>
                      </AlertDescription>
                    </Alert>
                  ))}
                </div>
              </CardContent>
            </Card>
          </TabsContent>

          {/* Analysis Tab */}
          <TabsContent value="analysis" className="space-y-6">
            <Card>
              <CardHeader>
                <CardTitle>Threat Intelligence Analysis</CardTitle>
                <CardDescription>Analyze raw threat intelligence content</CardDescription>
              </CardHeader>
              <CardContent>
                <div className="space-y-4">
                  <div className="space-y-2">
                    <Label htmlFor="analysis-content">Content to Analyze</Label>
                    <Textarea
                      id="analysis-content"
                      placeholder="Paste threat intelligence content here for analysis..."
                      rows={10}
                    />
                  </div>
                  <Button>
                    <Cpu className="h-4 w-4 mr-2" />
                    Analyze Content
                  </Button>
                </div>
              </CardContent>
            </Card>
          </TabsContent>
        </Tabs>
      </div>
    </div>
  )
}

export default App
