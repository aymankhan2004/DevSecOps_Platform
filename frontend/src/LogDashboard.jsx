import React, { useState, useEffect } from 'react';
// grab recharts components
import { LineChart, Line, BarChart, Bar, PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend } from 'recharts';
export default function LogDashboard() {
  const [logs, setLogs] = useState([]);
  const [trendData, setTrendData] = useState({ 
    total_events: 0, 
    unique_attackers: 0, 
    peak_hour: 'N/A', 
    top_ips: [], 
    hourly_trends: [], 
    threat_vectors: [], 
    mitre_data: [] 
  });
  const [ipRule, setIpRule] = useState('');
  const [criticalFile, setCriticalFile] = useState('');
  const [observedFiles, setObservedFiles] = useState([]);
  const [fileError, setFileError] = useState(''); // holds validation errors
  const [activeRules, setActiveRules] = useState([]);
  // holds ai insights from backend
  const [aiInsight, setAiInsight] = useState({
    text: "Gathering baseline telemetry... calculating statistical averages.",
    color: "#6b7280"
  });
  // state for high threats and shieldops toggle
  const [highThreats, setHighThreats] = useState([]);
  const [showShieldOps, setShowShieldOps] = useState(true);
  // search filters
  const [searchResults, setSearchResults] = useState([]);
  const [searchIp, setSearchIp] = useState('');
  const [searchDate, setSearchDate] = useState('');
  const [searchName, setSearchName] = useState('');
  const [reportStart, setReportStart] = useState('');
  const [reportEnd, setReportEnd] = useState('');
  // threat level and custom rules
  const [searchThreat, setSearchThreat] = useState('');
  const [ruleThreat, setRuleThreat] = useState('Severe');  
  const [ruleAction, setRuleAction] = useState('Label Only');
  const [activeFimAlert, setActiveFimAlert] = useState(null); //holds the active file alert
  const [forensicsModal, setForensicsModal] = useState(null); // holds the log object for the EDR modal
  // simple router state for views
  const [currentView, setCurrentView] = useState('dashboard');
  // Risk Score State
  const [riskScore, setRiskScore] = useState(0);
  // Custom Chart Tooltip for deep visibility on hover
  const CustomTooltip = ({ active, payload, label }) => {
    if (active && payload && payload.length) {
      const data = payload[0].payload;
      return (
        <div style={{ backgroundColor: '#ffffff', padding: '12px', border: '1px solid #e5e7eb', borderRadius: '6px', boxShadow: '0 4px 6px -1px rgba(0,0,0,0.1)', fontSize: '0.75rem', zIndex: 1000 }}>
          <p style={{ margin: '0 0 6px 0', fontWeight: '700', color: '#111827' }}>Time: {label}</p>
          <p style={{ margin: '0 0 4px 0', fontWeight: '600', color: getBadgeStyle(data.level).color }}>Threat: {data.level}</p>
          <p style={{ margin: '0 0 4px 0', color: '#374151' }}>IP: {data.ip}</p>
          <p style={{ margin: 0, color: '#6b7280', maxWidth: '250px', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>Event: {data.event}</p>
        </div>
      );
    }
    return null;
  };
  // map threat names to badge colors
  const getBadgeStyle = (level) => {
    const text = level || '';
    if (text.includes('Critical')) return { bg: '#111827', color: '#ffffff' };
    if (text.includes('Severe')) return { bg: '#fee2e2', color: '#991b1b' };
    if (text.includes('High')) return { bg: '#ffedd5', color: '#c2410c' };
    if (text.includes('Elevated')) return { bg: '#fef9c3', color: '#854d0e' };
    if (text.includes('Guarded')) return { bg: '#e0f2fe', color: '#075985' };
    if (text.includes('Integrity')) return { bg: '#f3e8ff', color: '#7e22ce' };
    return { bg: '#d1fae5', color: '#065f46' }; 
  };
  useEffect(() => {
    // load history on mount
    const loadHistory = async () => {
      try {
        // get normal history
        const response = await fetch('http://127.0.0.1:8000/history');
        const historyData = await response.json();
        if (historyData.status === 'Success' && historyData.data.length > 0) {
          setLogs(historyData.data);
        }    
        // get high threats
        const threatResponse = await fetch('http://127.0.0.1:8000/high-threats');
        const threatData = await threatResponse.json();
        if (threatData.status === 'Success' && threatData.data.length > 0) {
          setHighThreats(threatData.data);
        }
        // get observed files
        const filesResponse = await fetch('http://127.0.0.1:8000/critical-files');
        const filesData = await filesResponse.json();
        // update ui list if successful
        if (filesData.status === 'Success') {
            setObservedFiles(filesData.data);
        }
      } catch (error) {
        console.error("failed to fetch history");
      }
      // load active rules
      try {
        const rulesResponse = await fetch('http://127.0.0.1:8000/rules');
        const rulesData = await rulesResponse.json();
        if (rulesData.status === 'Success') {
          setActiveRules(rulesData.data);
        }
      } catch (error) {
        console.error("failed to fetch rules");
      }
    };
    loadHistory();
    // setup real time websocket connection
    const socket = new WebSocket('ws://localhost:8000/ws/telemetry');
    socket.onmessage = (event) => {
      const data = JSON.parse(event.data);
      // update risk score
      if (data.risk_score !== undefined) {
         setRiskScore(data.risk_score);
      }
      if (data.status === 'New') {
        setLogs(prevLogs => {
          const updatedLogs = [data.log, ...prevLogs].slice(0, 15);
          return updatedLogs;
        });
        // update high threats list
        if (data.log.threat_level.includes('Critical') || data.log.threat_level.includes('High') || data.log.threat_level.includes('Severe') || data.log.threat_level.includes('Integrity')) {
           setHighThreats(prev => [data.log, ...prev].slice(0, 15));
        }
        // trigger alert banner
        if (data.log.auth_event && (data.log.auth_event.includes('FIM ALERT') || data.log.auth_event.includes('Honeypot') || data.log.auth_event.includes('EDR ALERT'))) {
           setActiveFimAlert(data.log.auth_event);
        }  
        setAiInsight(data.insight);
      }
    };
    // cleanup connection on unmount
    return () => socket.close();
  }, []);
  const handleAddRule = async () => {
    if (!ipRule) return;
    try {
      await fetch('http://127.0.0.1:8000/add-rule', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target_ip: ipRule, action: ruleAction, threat_level: ruleThreat })
      });
      // get fresh rules from server
      const rulesResponse = await fetch('http://127.0.0.1:8000/rules');
      const rulesData = await rulesResponse.json();
      if (rulesData.status === 'Success') {
          setActiveRules(rulesData.data);
      }
      setIpRule('');
    } catch (err) {
      console.error("failed to add rule");
    }
  };
  const handleRemoveRule = async (ipToRemove) => {
    try {
      await fetch(`http://127.0.0.1:8000/remove-rule/${ipToRemove}`, { method: 'DELETE' });
      const rulesResponse = await fetch('http://127.0.0.1:8000/rules');
      const rulesData = await rulesResponse.json();
      if (rulesData.status === 'Success') {
          setActiveRules(rulesData.data);
      }
    } catch (err) {
      console.error("failed to remove rule");
    }
  };
  const handleUpdateRule = async (ipToUpdate, newThreat, currentAction) => {
    try {
      // send new threat level to backend while keeping the existing action
      await fetch('http://127.0.0.1:8000/add-rule', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ target_ip: ipToUpdate, action: currentAction, threat_level: newThreat })
      });
      // update rules list in ui
      const rulesResponse = await fetch('http://127.0.0.1:8000/rules');
      const rulesData = await rulesResponse.json();
      if (rulesData.status === 'Success') {
          setActiveRules(rulesData.data);
      }
    } catch (err) {
      console.error("failed to update rule");
    }
  };
  // run search queries
  const handleSearchLogs = async () => {
    try {
      // build url params
      const queryParams = new URLSearchParams({
        ip: searchIp,
        date: searchDate,
        name: searchName,
        threat_level: searchThreat
      }).toString();  
      const response = await fetch(`http://127.0.0.1:8000/search-logs?${queryParams}`);
      const resultData = await response.json();
      if (resultData.status === 'Success') {
        setSearchResults(resultData.data);
      }
    } catch (error) {
      console.error("search query failed");
    }
  };
  // trigger ZIP compliance report download with time range
  const handleDownloadReport = () => {
    let url = 'http://127.0.0.1:8000/export-compliance';
    if (reportStart && reportEnd) {
      url += `?start_date=${reportStart}&end_date=${reportEnd}`;
    }
    window.open(url, '_blank');
  };
  // trigger standard format download
  const handleDownloadCEF = () => {
    window.open('http://127.0.0.1:8000/export-cef', '_blank');
  };
  // format chart data so oldest is first
  // map threats to numbers for the graph
  const chartData = [...logs].reverse().map(log => {
    let score = 1;
    const level = log?.threat_level || '';
    if (level.includes('Severe') || level.includes('Critical') || level.includes('Integrity')) score = 5;
    else if (level.includes('High')) score = 4;
    else if (level.includes('Elevated')) score = 3;
    else if (level.includes('Guarded')) score = 2;
    else score = 1;
    return {
      time: log?.timestamp ? log.timestamp.split(' ')[1] : '',
      threatScore: score,
      level: level,
      ip: log?.ip || 'Unknown',
      event: log?.auth_event || 'No Event'
    };
  });
  return (
    <div style={{ display: 'flex', height: '100vh', fontFamily: 'system-ui, sans-serif', backgroundColor: '#f9fafb', color: '#111827', margin: 0, position: 'relative' }}>
      {/* shieldops toggle */}
      <button 
        onClick={() => setShowShieldOps(!showShieldOps)} 
        style={{ position: 'absolute', top: '16px', left: showShieldOps ? '290px' : '16px', zIndex: 1000, padding: '8px 16px', backgroundColor: '#4f46e5', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontWeight: '600', transition: 'left 0.3s ease' }}>
        {showShieldOps ? 'Hide ShieldOps' : 'Show ShieldOps'}
      </button>
      {/* sidebar and rules */}
      {showShieldOps && (
        <div style={{ width: '240px', boxSizing: 'border-box', backgroundColor: '#ffffff', borderRight: '1px solid #e5e7eb', padding: '24px', paddingTop: '60px', display: 'flex', flexDirection: 'column', height: '100vh', overflowY: 'auto' }}>
          <h2 style={{ fontSize: '1.25rem', fontWeight: '600', marginBottom: '24px' }}>ShieldOps</h2>
          <div style={{ marginBottom: '32px' }}>
            <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase', marginBottom: '12px' }}>Rule Engine</h3>
            {/* rule input */}
            <input
              type="text"
              value={ipRule}
              onChange={(e) => setIpRule(e.target.value)}
              placeholder="e.g., 192.168.1.12"
              style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', marginBottom: '8px', fontSize: '0.875rem' }}
            />
            <select
              value={ruleAction}
              onChange={(e) => setRuleAction(e.target.value)}
              style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', marginBottom: '8px', fontSize: '0.875rem' }}
            >
              <option value="Label Only">Label Only (Passive)</option>
              <option value="Block at Firewall">Block at OS Firewall (Active)</option>
            </select>
            <select
              value={ruleThreat}
              onChange={(e) => setRuleThreat(e.target.value)}
              style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', marginBottom: '12px', fontSize: '0.875rem' }}
            >
              <option value="Low">Low</option>
              <option value="Guarded">Guarded</option>
              <option value="Elevated">Elevated</option>
              <option value="High">High</option>
              <option value="Severe">Severe</option>
              <option value="Critical">Critical</option>
            </select>
            <button
              onClick={handleAddRule}
              style={{ width: '100%', backgroundColor: '#4f46e5', color: '#ffffff', padding: '8px 12px', border: 'none', borderRadius: '6px', fontWeight: '500', cursor: 'pointer', fontSize: '0.875rem' }}
            >
              Add IP Rule
            </button>
          </div>
          <div>
            <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase', marginBottom: '12px' }}>Active Rules</h3>
            {activeRules.length === 0 ? (
              <p style={{ fontSize: '0.875rem', color: '#9ca3af' }}>No rules configured.</p>
            ) : (
              <ul style={{ listStyle: 'none', padding: 0, margin: 0 }}>
                {activeRules.map((rule, idx) => (
                  <li key={idx} style={{ display: 'flex', flexDirection: 'column', gap: '24px', padding: '12px', backgroundColor: '#f3f4f6', borderRadius: '6px', marginBottom: '12px', fontSize: '0.75rem', fontWeight: '500' }}>                    
                    <div>
                      <span style={{ display: 'block', color: '#111827', fontWeight: '700' }}>{rule.target_ip}</span>
                      <span style={{ display: 'block', color: getBadgeStyle(rule.threat_level).color }}>{rule.threat_level}</span>
                      <span style={{ display: 'block', color: '#6b7280', fontSize: '0.65rem', textTransform: 'uppercase', marginTop: '4px' }}>Mode: {rule.action || 'Label Only'}</span>
                    </div>
                    <select
                      value={rule.threat_level}
                      onChange={(e) => handleUpdateRule(rule.target_ip, e.target.value, rule.action || 'Label Only')}
                      style={{ 
                        width: '80%', 
                        padding: '6px', 
                        borderRadius: '4px', 
                        border: `1px solid ${getBadgeStyle(rule.threat_level).color}`, 
                        backgroundColor: getBadgeStyle(rule.threat_level).bg,
                        color: getBadgeStyle(rule.threat_level).color,
                        fontWeight: '600',
                        fontSize: '0.75rem',
                        cursor: 'pointer'
                      }}
                    >
                      <option value="Low">Low</option>
                      <option value="Guarded">Guarded</option>
                      <option value="Elevated">Elevated</option>
                      <option value="High">High</option>
                      <option value="Severe">Severe</option>
                      <option value="Critical">Critical</option>
                    </select>
                    <button onClick={() => handleRemoveRule(rule.target_ip)} style={{ backgroundColor: '#fee2e2', color: '#991b1b', border: 'none', borderRadius: '4px', padding: '4px 8px', cursor: 'pointer', fontWeight: '600' }}>X</button>
                  </li>
                ))}
              </ul>
            )}
          </div>
          {/* critical files tracker */}
          <div style={{ marginTop: '32px' }}>
            <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase', marginBottom: '12px' }}>Critical Files</h3>
            <input 
              type="text" 
              value={criticalFile}
              onChange={(e) => setCriticalFile(e.target.value)}
              placeholder="D:\DevSecOps_Platform\backend\secure_config.txt" 
              style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', marginBottom: '8px', fontSize: '0.875rem' }} 
            />
            <button 
              onClick={async () => {
                setFileError(''); // clear old errors
                if(criticalFile) {
                  try {
                    const res = await fetch('http://127.0.0.1:8000/add-critical-file', { 
                        method: 'POST', 
                        body: JSON.stringify({path: criticalFile}), 
                        headers: {'Content-Type': 'application/json'}
                    });
                    const data = await res.json();
                    if (data.status === 'Error') {
                        setFileError(data.message); // show error in ui
                    } else {
                        // refresh the watched list
                        const listRes = await fetch('http://127.0.0.1:8000/critical-files');
                        const listData = await listRes.json();
                        if (listData.status === 'Success') {
                            setObservedFiles(listData.data);
                        }
                        setCriticalFile('');
                    }
                  } catch (err) {
                    setFileError('server connection failed');
                  }
                }
              }} 
              style={{ width: '100%', padding: '8px', backgroundColor: '#059669', color: 'white', border: 'none', borderRadius: '6px', fontWeight: '500', cursor: 'pointer', fontSize: '0.875rem' }}
            >
              Observe File
            </button>           
            {/* show path errors */}
            {fileError && (
                <p style={{ color: '#dc2626', fontSize: '0.75rem', marginTop: '8px', fontWeight: '500' }}>{fileError}</p>
            )}
            {/* list watched files */}
            {observedFiles.length > 0 && (
              <ul style={{ listStyle: 'none', padding: 0, margin: '16px 0 0 0' }}>
                {observedFiles.map((file, idx) => (
                  <li key={idx} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px', backgroundColor: '#f3f4f6', borderRadius: '6px', marginBottom: '8px', fontSize: '0.75rem', wordBreak: 'break-all' }}>
                    <span style={{ color: '#111827', fontWeight: '600', marginRight: '8px' }}>{file}</span>
                    <button 
                      onClick={async () => {
                        try {
                          // stop watching file
                          await fetch('http://127.0.0.1:8000/remove-critical-file', {
                              method: 'POST',
                              body: JSON.stringify({path: file}),
                              headers: {'Content-Type': 'application/json'}
                          });
                          // remove from ui list
                          setObservedFiles(observedFiles.filter(f => f !== file));
                        } catch (err) {
                          console.error("failed to remove file");
                        }
                      }}
                      style={{ backgroundColor: '#fee2e2', color: '#991b1b', border: 'none', borderRadius: '4px', padding: '4px 8px', cursor: 'pointer', fontWeight: '700' }}
                    >
                      X
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
      {/* main content */}
      <div style={{ flex: 1, padding: '40px', overflowY: 'auto' }}>
        {/* back button */}
        {currentView !== 'dashboard' && (
          <button onClick={() => setCurrentView('dashboard')} style={{ marginBottom: '24px', padding: '8px 16px', backgroundColor: '#374151', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '0.875rem', fontWeight: '600' }}>
            ← Back to Main Dashboard
          </button>
        )}
        {/* main dashboard view */}
        {currentView === 'dashboard' && (
          <>
            <div style={{ marginBottom: '24px' }}>
              <h1 style={{ fontSize: '1.875rem', fontWeight: '700', marginBottom: '8px' }}>Runtime Analytics & AI Insights</h1>
            </div>
            {/* PERSISTENT THREAT BANNER */}
            {activeFimAlert && (
              <div style={{ backgroundColor: activeFimAlert.includes('EDR') ? '#111827' : '#dc2626', color: '#ffffff', padding: '16px', borderRadius: '8px', marginBottom: '24px', fontWeight: '700', fontSize: '1rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', boxShadow: '0 4px 6px -1px rgba(0, 0, 0, 0.1)', border: activeFimAlert.includes('EDR') ? '1px solid #374151' : 'none' }}>
                <span> 🚨 {activeFimAlert}</span>
                <button onClick={() => setActiveFimAlert(null)} style={{ background: 'transparent', border: '1px solid #ffffff', color: '#ffffff', padding: '6px 16px', borderRadius: '4px', cursor: 'pointer', fontWeight: '600' }}>
                  Dismiss Alert
                </button>
              </div>
            )}
            {/* top section with chart */}
            <div style={{ display: 'flex', gap: '24px', marginBottom: '24px', height: '250px' }}>
              <div style={{ flex: 1, backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', padding: '24px', boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.1)', display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
                <div>
                  <h3 style={{ fontSize: '1rem', fontWeight: '600', color: '#111827', marginBottom: '12px' }}>Automated Threat Analysis</h3>
                  <p style={{ fontSize: '0.875rem', color: aiInsight.color, lineHeight: '1.5', fontWeight: aiInsight.color === '#dc2626' ? '700' : '400' }}>
                    {aiInsight.text}
                  </p>
                </div>
                <div style={{ marginTop: '16px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', borderTop: '1px solid #e5e7eb', paddingTop: '16px' }}>
                  <span style={{ fontSize: '0.875rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Security Posture Score</span>
                  <span style={{ fontSize: '1.875rem', fontWeight: '800', color: riskScore <= 40 ? '#dc2626' : riskScore <= 70 ? '#ea580c' : '#059669' }}>
                    {riskScore} / 100
                  </span>
                </div>
              </div>
              <div style={{ flex: 2, backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', padding: '24px', boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.1)' }}>
                 <h3 style={{ fontSize: '1rem', fontWeight: '600', color: '#111827', marginBottom: '12px' }}>Live Threat Severity</h3>
                 <ResponsiveContainer width="100%" height="80%">
                    <LineChart data={chartData}>
                      <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#e5e7eb" />
                      <XAxis dataKey="time" tick={{ fontSize: 12, fill: '#6b7280' }} />
                      <YAxis domain={[1, 5]} ticks={[1, 2, 3, 4, 5]} tickFormatter={(val) => ['Low', 'Guarded', 'Elevated', 'High', 'Severe'][val - 1]} tick={{ fontSize: 12, fill: '#6b7280' }} />
                      <Tooltip content={<CustomTooltip />} />
                      <Line type="monotone" dataKey="threatScore" stroke="#4f46e5" strokeWidth={2} dot={{ r: 4, fill: '#4f46e5' }} />
                    </LineChart>
                 </ResponsiveContainer>
              </div>
            </div>
            {/* live data table */}
            <div style={{ backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.1)', overflow: 'hidden' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>
                <thead style={{ backgroundColor: '#f9fafb', borderBottom: '1px solid #e5e7eb' }}>
                  <tr>
                    <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Timestamp</th>
                    <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Source IP</th>
                    <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Authentication Event</th>
                    <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Threat Level (CIS)</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.length === 0 ? (
                    <tr><td colSpan="4" style={{ padding: '24px', textAlign: 'center', color: '#6b7280', fontSize: '0.875rem' }}>Awaiting telemetry...</td></tr>
                  ) : (
                    logs.map((log, index) => (
                      <tr key={index} style={{ borderBottom: '1px solid #e5e7eb', backgroundColor: '#ffffff' }}>
                        <td style={{ padding: '16px 24px', fontSize: '0.875rem', color: '#374151' }}>{log.timestamp}</td>
                        <td style={{ padding: '16px 24px', fontSize: '0.875rem', fontWeight: '500', color: '#111827' }}>{log.ip}</td>
                        <td style={{ padding: '16px 24px', fontSize: '0.875rem', color: '#4b5563' }}>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', alignItems: 'flex-start' }}>
                            <span>{log.auth_event}</span>
                            {log.forensics && (
                              <button onClick={() => setForensicsModal(log)} style={{ padding: '4px 12px', backgroundColor: '#111827', color: '#ffffff', border: 'none', borderRadius: '4px', fontSize: '0.75rem', cursor: 'pointer', fontWeight: '600' }}>
                               View Forensics
                              </button>
                            )}
                          </div>
                        </td>
                        <td style={{ padding: '16px 24px' }}>
                          <span style={{ padding: '4px 10px', borderRadius: '9999px', fontSize: '0.75rem', fontWeight: '600', backgroundColor: getBadgeStyle(log.threat_level).bg, color: getBadgeStyle(log.threat_level).color }}>
                            {log.threat_level}
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            {/* search page header */}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '40px', marginBottom: '16px', flexWrap: 'wrap', gap: '16px' }}>
                <h3 style={{ fontSize: '1.125rem', fontWeight: '700', color: '#111827', margin: 0 }}>Advanced Historical Log Search</h3>
                {/* enterprise reporting controls */}
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', backgroundColor: '#f9fafb', padding: '8px', borderRadius: '8px', border: '1px solid #e5e7eb' }}>
                    <span style={{ fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase' }}>Report Range:</span>
                    <input type="date" value={reportStart} onChange={(e) => setReportStart(e.target.value)} style={{ padding: '6px', fontSize: '0.75rem', borderRadius: '4px', border: '1px solid #d1d5db' }} />
                    <span style={{ fontSize: '0.75rem', color: '#6b7280' }}>to</span>
                    <input type="date" value={reportEnd} onChange={(e) => setReportEnd(e.target.value)} style={{ padding: '6px', fontSize: '0.75rem', borderRadius: '4px', border: '1px solid #d1d5db' }} />
                    <button onClick={handleDownloadReport} style={{ padding: '8px 16px', backgroundColor: '#059669', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '0.75rem', fontWeight: '600' }}>
                        Export Auditable ZIP Package
                    </button>
                    <button onClick={handleDownloadCEF} style={{ padding: '8px 16px', backgroundColor: '#2563eb', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '0.75rem', fontWeight: '600' }}>
                        Export CEF Logs
                    </button>
                </div>
                <div>
                    <button onClick={async () => { 
                        const res = await fetch('http://127.0.0.1:8000/trends');
                        const data = await res.json();
                        if (data.status === 'Success') {
                            setTrendData({ 
                                total_events: data.total_events,
                                unique_attackers: data.unique_attackers,
                                peak_hour: data.peak_hour,
                                top_ips: data.top_ips, 
                                hourly_trends: data.hourly_trends,
                                threat_vectors: data.threat_vectors,
                                mitre_data: data.mitre_data
                            });
                        }
                        setCurrentView('trends'); 
                    }} style={{ padding: '8px 16px', backgroundColor: '#4f46e5', color: '#fff', border: 'none', borderRadius: '6px', marginRight: '8px', cursor: 'pointer', fontSize: '0.75rem', fontWeight: '600' }}> View Trend Dashboards</button>
                    <button onClick={async () => { 
                        const res = await fetch('http://127.0.0.1:8000/history');
                        const data = await res.json();
                        if (data.status === 'Success') setSearchResults(data.data);
                        setCurrentView('fullHistory'); 
                    }} style={{ padding: '8px 16px', backgroundColor: '#374151', color: '#fff', border: 'none', borderRadius: '6px', marginRight: '8px', cursor: 'pointer', fontSize: '0.75rem' }}>View Entire Historical Database Page</button>
                    <button onClick={async () => { 
                        const res = await fetch('http://127.0.0.1:8000/high-threats');
                        const data = await res.json();
                        if (data.status === 'Success') setSearchResults(data.data);
                        setCurrentView('fullHighThreats'); 
                    }} style={{ padding: '8px 16px', backgroundColor: '#991b1b', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '0.75rem' }}>View Entire High Threats Database Page</button>
                </div>
            </div>
          </>
        )}
        {/* paginated dashboard views */}
        {currentView !== 'dashboard' && (
          <h1 style={{ fontSize: '1.875rem', fontWeight: '700', marginBottom: '24px', color: currentView === 'fullHighThreats' ? '#dc2626' : '#111827' }}>
            {currentView === 'fullHistory' ? 'Entire Historical Log Database' : currentView === 'trends' ? 'Macro Trend Analytics' : 'Critical & High Threats Log Database'}
          </h1>
        )}
        {/* TREND DASHBOARDS RENDER BLOCK */}
        {currentView === 'trends' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>           
            {/* TOP ROW: KPI METRIC SUMMARY CARDS */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '16px' }}>
              <div style={{ backgroundColor: '#ffffff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.05)' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Total Telemetry Events</span>
                <h2 style={{ fontSize: '1.75rem', fontWeight: '800', color: '#111827', margin: '8px 0 0 0' }}>{trendData.total_events}</h2>
              </div>
              <div style={{ backgroundColor: '#ffffff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.05)' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Unique External IPs</span>
                <h2 style={{ fontSize: '1.75rem', fontWeight: '800', color: '#ef4444', margin: '8px 0 0 0' }}>{trendData.unique_attackers}</h2>
              </div>
              <div style={{ backgroundColor: '#ffffff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.05)' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Peak Activity Hour</span>
                <h2 style={{ fontSize: '1.75rem', fontWeight: '800', color: '#4f46e5', margin: '8px 0 0 0' }}>{trendData.peak_hour}</h2>
              </div>
              <div style={{ backgroundColor: '#ffffff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.05)' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Threat Engine Status</span>
                <h2 style={{ fontSize: '1.25rem', fontWeight: '700', color: '#059669', margin: '12px 0 0 0' }}>ACTIVE (6 Vectors)</h2>
              </div>
            </div>
            {/* MIDDLE ROW: TOP IPs & HOURLY HEATMAP */}
            <div style={{ display: 'flex', gap: '24px', height: '320px' }}>
               <div style={{ flex: 1, backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', padding: '20px', boxShadow: '0 1px 3px rgba(0, 0, 0, 0.1)' }}>
                 <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#111827', marginBottom: '12px', textTransform: 'uppercase' }}>Top Threat Actors (IP)</h3>
                 <ResponsiveContainer width="100%" height="85%">
                    <BarChart data={trendData.top_ips} layout="vertical" margin={{ left: 10 }}>
                      <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="#e5e7eb" />
                      <XAxis type="number" tick={{ fontSize: 11, fill: '#6b7280' }} />
                      <YAxis dataKey="ip" type="category" width={110} tick={{ fontSize: 11, fill: '#374151', fontWeight: '600' }} />
                      <Tooltip contentStyle={{ borderRadius: '8px', border: 'none', boxShadow: '0 4px 6px -1px rgba(0,0,0,0.1)' }} />
                      <Bar dataKey="count" fill="#dc2626" radius={[0, 4, 4, 0]} />
                    </BarChart>
                 </ResponsiveContainer>
               </div>              
               <div style={{ flex: 1.5, backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', padding: '20px', boxShadow: '0 1px 3px rgba(0, 0, 0, 0.1)' }}>
                 <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#111827', marginBottom: '12px', textTransform: 'uppercase' }}>Alert Distribution by Hour (24h Window)</h3>
                 <ResponsiveContainer width="100%" height="85%">
                    <BarChart data={trendData.hourly_trends}>
                      <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#e5e7eb" />
                      <XAxis dataKey="hour" tick={{ fontSize: 10, fill: '#6b7280' }} />
                      <YAxis tick={{ fontSize: 11, fill: '#6b7280' }} />
                      <Tooltip contentStyle={{ borderRadius: '8px', border: 'none', boxShadow: '0 4px 6px -1px rgba(0,0,0,0.1)' }} />
                      <Bar dataKey="alerts" fill="#4f46e5" radius={[4, 4, 0, 0]} />
                    </BarChart>
                 </ResponsiveContainer>
               </div>
            </div>
            {/* BOTTOM ROW: VECTOR BREAKDOWN & MITRE ATT&CK Breakdown */}
            <div style={{ display: 'flex', gap: '24px', height: '340px' }}>
               <div style={{ flex: 1, backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', padding: '20px', boxShadow: '0 1px 3px rgba(0, 0, 0, 0.1)' }}>
                 <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#111827', marginBottom: '8px', textTransform: 'uppercase' }}>Threat Vector Categories</h3>
                 <ResponsiveContainer width="100%" height="85%">
                    <PieChart>
                      <Pie data={trendData.threat_vectors || []} cx="50%" cy="50%" innerRadius={50} outerRadius={80} paddingAngle={4} dataKey="value">
                        {/* provide fallback array to prevent undefined mapping crash */}
                        {(trendData.threat_vectors || []).map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={['#dc2626', '#ea580c', '#f59e0b', '#8b5cf6', '#10b981', '#6b7280'][index % 6]} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={{ borderRadius: '8px' }} />
                      <Legend wrapperStyle={{ fontSize: '0.75rem', paddingTop: '10px' }} />
                    </PieChart>
                 </ResponsiveContainer>
               </div>
               <div style={{ flex: 1.5, backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', padding: '20px', boxShadow: '0 1px 3px rgba(0, 0, 0, 0.1)' }}>
                 <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#111827', marginBottom: '12px', textTransform: 'uppercase' }}>MITRE ATT&CK Technique Frequency</h3>
                 <ResponsiveContainer width="100%" height="85%">
                    <BarChart data={trendData.mitre_data}>
                      <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#e5e7eb" />
                      <XAxis dataKey="technique" tick={{ fontSize: 10, fill: '#374151', fontWeight: '500' }} />
                      <YAxis tick={{ fontSize: 11, fill: '#6b7280' }} />
                      <Tooltip contentStyle={{ borderRadius: '8px', border: 'none', boxShadow: '0 4px 6px -1px rgba(0,0,0,0.1)' }} />
                      <Bar dataKey="count" fill="#0d9488" radius={[4, 4, 0, 0]} />
                    </BarChart>
                 </ResponsiveContainer>
               </div>
            </div>

          </div>
        )}
        {/* Wrap search tools and table so they hide when viewing trends */}
        {currentView !== 'dashboard' && currentView !== 'trends' && (
          <>
            {/* search tools */}
            <div style={{ display: 'flex', gap: '16px', backgroundColor: '#ffffff', padding: '16px', borderRadius: '8px', border: '1px solid #e5e7eb', marginBottom: '24px', alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <div style={{ flex: 1, minWidth: '150px' }}>
            <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase', marginBottom: '6px' }}>Filter by IP Address</label>
            <input type="text" value={searchIp} onChange={(e) => setSearchIp(e.target.value)} placeholder="e.g. 47.128" style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '0.875rem' }} />
          </div>
          <div style={{ flex: 1, minWidth: '150px' }}>
            <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase', marginBottom: '6px' }}>Filter by Date/Time</label>
            <input type="text" value={searchDate} onChange={(e) => setSearchDate(e.target.value)} placeholder="e.g. 2026-07-14" style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '0.875rem' }} />
          </div>
          <div style={{ flex: 1, minWidth: '150px' }}>
            <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase', marginBottom: '6px' }}>Filter by Event Name</label>
            <input type="text" value={searchName} onChange={(e) => setSearchName(e.target.value)} placeholder="e.g. Failed" style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '0.875rem' }} />
          </div>
          <div style={{ flex: 1, minWidth: '150px' }}>
            <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase', marginBottom: '6px' }}>Filter by Threat Level</label>
            <select value={searchThreat} onChange={(e) => setSearchThreat(e.target.value)} style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '0.875rem' }}>
              <option value="">All Levels</option>
              <option value="Low">Low</option>
              <option value="Guarded">Guarded</option>
              <option value="Elevated">Elevated</option>
              <option value="High">High</option>
              <option value="Severe">Severe</option>
              <option value="Critical">Critical</option>
            </select>
          </div>
          <button onClick={handleSearchLogs} style={{ padding: '8px 24px', backgroundColor: '#4f46e5', color: '#ffffff', border: 'none', borderRadius: '6px', fontWeight: '600', cursor: 'pointer', height: '38px', fontSize: '0.875rem' }}>
            Query Logs
          </button>
        </div>
        {/* results table */}
        <div style={{ backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.1)', overflow: 'hidden', marginBottom: '40px' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>
            <thead style={{ backgroundColor: currentView === 'fullHighThreats' ? '#fef2f2' : '#f3f4f6', borderBottom: '1px solid #e5e7eb' }}>
              <tr>
                <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: currentView === 'fullHighThreats' ? '#991b1b' : '#4b5563', textTransform: 'uppercase' }}>Timestamp</th>
                <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: currentView === 'fullHighThreats' ? '#991b1b' : '#4b5563', textTransform: 'uppercase' }}>Source IP Reference</th>
                <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: currentView === 'fullHighThreats' ? '#991b1b' : '#4b5563', textTransform: 'uppercase' }}>Authentication Details</th>
                <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: currentView === 'fullHighThreats' ? '#991b1b' : '#4b5563', textTransform: 'uppercase' }}>Threat Status (CIS)</th>
              </tr>
            </thead>
            <tbody>
              {searchResults.length === 0 ? (
                <tr><td colSpan="4" style={{ padding: '24px', textAlign: 'center', color: '#9ca3af', fontSize: '0.875rem' }}>Enter filter criteria parameters above and click Query Logs to scan database documents.</td></tr>
              ) : (
                searchResults
                  .filter(log => {
                    // hide low threats in high threat view
                    if (currentView === 'fullHighThreats') {
                      return !log.threat_level.includes('Low') && !log.threat_level.includes('Guarded');
                    }
                    return true;
                  })
                  .map((log, index) => (
                  <tr key={index} style={{ borderBottom: '1px solid #e5e7eb', backgroundColor: '#ffffff' }}>
                    <td style={{ padding: '16px 24px', fontSize: '0.875rem', color: '#374151' }}>{log.timestamp}</td>
                    <td style={{ padding: '16px 24px', fontSize: '0.875rem', fontWeight: '500', color: '#111827' }}>{log.ip}</td>
                    <td style={{ padding: '16px 24px', fontSize: '0.875rem', color: '#4b5563' }}>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', alignItems: 'flex-start' }}>
                        <span>{log.auth_event}</span>
                        {log.forensics && (
                          <button onClick={() => setForensicsModal(log)} style={{ padding: '4px 12px', backgroundColor: '#111827', color: '#ffffff', border: 'none', borderRadius: '4px', fontSize: '0.75rem', cursor: 'pointer', fontWeight: '600' }}>
                            🔍 View Forensics
                          </button>
                        )}
                      </div>
                    </td>
                    <td style={{ padding: '16px 24px' }}>
                      <span style={{ padding: '4px 10px', borderRadius: '9999px', fontSize: '0.75rem', fontWeight: '600', backgroundColor: getBadgeStyle(log.threat_level).bg, color: getBadgeStyle(log.threat_level).color }}>
                        {log.threat_level}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
          </>
        )}
      </div>
      {/* FORENSICS MODAL OVERLAY */}
      {forensicsModal && (
        <div style={{ position: 'fixed', top: 0, left: 0, right: 0, bottom: 0, backgroundColor: 'rgba(17, 24, 39, 0.8)', zIndex: 9999, display: 'flex', justifyContent: 'center', alignItems: 'center' }}>
          <div style={{ backgroundColor: '#1f2937', color: '#f9fafb', width: '800px', borderRadius: '8px', boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.5)', overflow: 'hidden', border: '1px solid #374151' }}>
            {/* Modal Header */}
            <div style={{ padding: '16px 24px', borderBottom: '1px solid #374151', display: 'flex', justifyContent: 'space-between', alignItems: 'center', backgroundColor: '#111827' }}>
              <h2 style={{ margin: 0, fontSize: '1.25rem', fontWeight: '700', color: '#f87171' }}>Deep Forensics Analysis (EDR)</h2>
              <button onClick={() => setForensicsModal(null)} style={{ background: 'transparent', border: 'none', color: '#9ca3af', fontSize: '1.25rem', cursor: 'pointer' }}>✖</button>
            </div>
            
            {/* Modal Body */}
            <div style={{ padding: '24px', display: 'flex', flexDirection: 'column', gap: '24px' }}>
              
              {/* Execution Tree */}
              <div>
                <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#9ca3af', textTransform: 'uppercase', marginBottom: '12px' }}>Process Execution Tree</h3>
                <div style={{ backgroundColor: '#111827', padding: '16px', borderRadius: '6px', fontFamily: 'monospace', fontSize: '0.875rem', color: '#a78bfa' }}>
                  <div style={{ marginBottom: '8px' }}>
                    <span style={{ color: '#9ca3af' }}>Parent Process:</span> {forensicsModal.forensics.parent_image}
                  </div>
                  <div style={{ marginBottom: '16px', paddingLeft: '16px', borderLeft: '2px solid #374151', color: '#d1d5db' }}>
                    └─ <span style={{ color: '#9ca3af' }}>Cmd:</span> {forensicsModal.forensics.parent_cmd}
                  </div>
                  <div style={{ marginBottom: '8px' }}>
                    <span style={{ color: '#ef4444' }}>↳ Child Process (Threat):</span> {forensicsModal.forensics.image}
                  </div>
                  <div style={{ paddingLeft: '16px', borderLeft: '2px solid #ef4444', color: '#fca5a5' }}>
                    └─ <span style={{ color: '#ef4444' }}>Cmd:</span> {forensicsModal.forensics.cmd}
                  </div>
                </div>
              </div>

              {/* Network & DLLs Split */}
              <div style={{ display: 'flex', gap: '24px' }}>
                <div style={{ flex: 1 }}>
                  <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#9ca3af', textTransform: 'uppercase', marginBottom: '12px' }}>Network Connections</h3>
                  {forensicsModal.forensics.network.length === 0 ? (
                    <div style={{ padding: '12px', backgroundColor: '#111827', borderRadius: '6px', fontSize: '0.875rem', color: '#6b7280', textAlign: 'center' }}>No network activity detected</div>
                  ) : (
                    <ul style={{ listStyle: 'none', padding: 0, margin: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
                      {forensicsModal.forensics.network.map((net, i) => (
                        <li key={i} style={{ padding: '8px 12px', backgroundColor: '#111827', borderRadius: '4px', fontSize: '0.875rem', color: '#fca5a5', borderLeft: '3px solid #ef4444' }}>{net}</li>
                      ))}
                    </ul>
                  )}
                </div>

                <div style={{ flex: 1 }}>
                  <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#9ca3af', textTransform: 'uppercase', marginBottom: '12px' }}>Modules / DLLs Loaded</h3>
                  {forensicsModal.forensics.dlls.length === 0 ? (
                    <div style={{ padding: '12px', backgroundColor: '#111827', borderRadius: '6px', fontSize: '0.875rem', color: '#6b7280', textAlign: 'center' }}>No malicious DLLs identified</div>
                  ) : (
                    <ul style={{ listStyle: 'none', padding: 0, margin: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
                      {forensicsModal.forensics.dlls.map((dll, i) => (
                        <li key={i} style={{ padding: '8px 12px', backgroundColor: '#111827', borderRadius: '4px', fontSize: '0.875rem', color: '#a78bfa', borderLeft: '3px solid #8b5cf6' }}>{dll}</li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

            </div>
          </div>
        </div>
      )}

    </div>
  );
}