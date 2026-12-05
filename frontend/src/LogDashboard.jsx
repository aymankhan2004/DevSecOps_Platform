// Import the React library and specific hooks for state management and side effects
import React, { useState, useEffect, useRef } from 'react';
// Import Recharts components for building interactive data visualizations
import { LineChart, Line, BarChart, Bar, PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend } from 'recharts';
import ReactFlow, { Background, Controls, MarkerType } from 'reactflow';
import 'reactflow/dist/style.css';
// Import the Steganography Modal component from the local directory
import SteganographyModal from './SteganographyModal';
// Define a sub-component that actively polls the backend to see if a PCAP capture has finished generating
const PcapDownloadButton = ({ filename }) => {
  const [status, setStatus] = useState('Generating');
  useEffect(() => {
    let interval;
    const checkStatus = async () => {
      try {
        const res = await fetch(`http://127.0.0.1:8000/api/pcap/check/${filename}`);
        const data = await res.json();
        // Stop polling once the backend confirms the file is either fully ready or permanently empty
        if (data.status === 'Ready' || data.status === 'Empty') {
          setStatus(data.status);
          clearInterval(interval);
        }
      } catch (e) {
         // Silently ignore network errors during polling
      }
    };  
    // Check immediately on render, then poll every 3 seconds
    checkStatus();
    interval = setInterval(checkStatus, 3000);
    return () => clearInterval(interval);
  }, [filename]);
  // If the attacker dropped the connection instantly, no packets were captured
  if (status === 'Empty') {
    return <span style={{ padding: '4px 12px', backgroundColor: '#374151', color: '#9ca3af', borderRadius: '4px', fontSize: '0.75rem', fontWeight: '600', display: 'inline-block' }}>[0 Bytes] Empty Capture</span>;
  } 
  // Display a visual indicator while the backend thread finishes the 30-second capture
  if (status === 'Generating') {
    return <span style={{ padding: '4px 12px', backgroundColor: '#d97706', color: '#ffffff', borderRadius: '4px', fontSize: '0.75rem', fontWeight: '600', display: 'inline-block' }}>Capturing (30s)...</span>;
  }
  // ONLY render the actual green download button when valid data has been secured
  return (
    <a 
      href={`http://127.0.0.1:8000/download-pcap/${filename}`} 
      target="_blank" 
      rel="noreferrer" 
      style={{ padding: '4px 12px', backgroundColor: '#059669', color: '#ffffff', textDecoration: 'none', borderRadius: '4px', fontSize: '0.75rem', cursor: 'pointer', fontWeight: '600', display: 'inline-block' }}
    >
      [Download] PCAP
    </a>
  );
};
// Export the main functional component for the dashboard
export default function LogDashboard() {
  // Wireshark 3-Pane Inspection Engine Sub-Component
const WiresharkInspectorPane = ({ packets, onUploadNew }) => {
  const [selectedPkt, setSelectedPkt] = useState(packets[0] || null);
  const [filterText, setFilterText] = useState('');

  // Real-time Display Filtering
  const filteredPackets = packets.filter(pkt => {
    if (!filterText) return true;
    const term = filterText.toLowerCase();
    return (
      pkt.info?.toLowerCase().includes(term) ||
      pkt.ascii?.toLowerCase().includes(term) ||
      pkt.hex?.toLowerCase().includes(term) ||
      pkt.id?.toString().includes(term)
    );
  });

  return (
    <div style={{ backgroundColor: '#0f172a', borderRadius: '8px', padding: '16px', color: '#f8fafc', fontFamily: 'monospace', display: 'flex', flexDirection: 'column', gap: '16px' }}>
      
      {/* Top Bar: Filter Input & Action Buttons */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px', background: '#1e293b', padding: '10px', borderRadius: '6px' }}>
        <div style={{ flex: 1, display: 'flex', alignItems: 'center', gap: '8px' }}>
          <span style={{ color: '#38bdf8', fontWeight: 'bold', fontSize: '0.85rem' }}>Display Filter:</span>
          <input 
            type="text" 
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
            placeholder="Apply display filter... (e.g. 220, FTP, TCP, 2121)"
            style={{ flex: 1, backgroundColor: '#0f172a', border: '1px solid #334155', color: '#38bdf8', padding: '6px 12px', borderRadius: '4px', fontSize: '0.85rem' }}
          />
        </div>
        <button onClick={onUploadNew} style={{ padding: '6px 16px', background: '#2563eb', color: '#fff', border: 'none', borderRadius: '4px', cursor: 'pointer', fontWeight: '600', fontSize: '0.8rem' }}>
          Upload Another PCAP
        </button>
      </div>

      {/* Pane 1: Packet List Table (Top Pane) */}
      <div style={{ maxHeight: '220px', overflowY: 'auto', border: '1px solid #334155', borderRadius: '6px', background: '#020617' }}>
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem' }}>
          <thead>
            <tr style={{ background: '#1e293b', color: '#94a3b8', textAlign: 'left', position: 'sticky', top: 0 }}>
              <th style={{ padding: '6px 10px' }}>No.</th>
              <th style={{ padding: '6px 10px' }}>Length</th>
              <th style={{ padding: '6px 10px' }}>Protocol</th>
              <th style={{ padding: '6px 10px' }}>Info / Summary</th>
            </tr>
          </thead>
          <tbody>
            {filteredPackets.map((pkt) => {
              const isSelected = selectedPkt?.id === pkt.id;
              const isFtpPayload = pkt.ascii?.includes('220 Microsoft FTP');
              return (
                <tr 
                  key={pkt.id} 
                  onClick={() => setSelectedPkt(pkt)}
                  style={{ 
                    cursor: 'pointer',
                    background: isSelected ? '#0284c7' : isFtpPayload ? '#064e3b' : '#0f172a',
                    color: isSelected ? '#ffffff' : isFtpPayload ? '#34d399' : '#e2e8f0',
                    borderBottom: '1px solid #1e293b'
                  }}
                >
                  <td style={{ padding: '6px 10px' }}>{pkt.id}</td>
                  <td style={{ padding: '6px 10px' }}>{pkt.length} bytes</td>
                  <td style={{ padding: '6px 10px', fontWeight: 'bold' }}>{isFtpPayload ? 'FTP' : 'TCP'}</td>
                  <td style={{ padding: '6px 10px', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>{pkt.info}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Split Bottom Container: Details Tree (Pane 2) + Hex Dump (Pane 3) */}
      {selectedPkt && (
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
          
          {/* Pane 2: Packet Details Tree */}
          <div style={{ background: '#1e293b', border: '1px solid #334155', borderRadius: '6px', padding: '12px', fontSize: '0.8rem', maxHeight: '250px', overflowY: 'auto' }}>
            <h4 style={{ margin: '0 0 8px 0', color: '#38bdf8', borderBottom: '1px solid #334155', paddingBottom: '4px' }}>
              Frame {selectedPkt.id}: {selectedPkt.length} bytes captured
            </h4>
            <div style={{ color: '#cbd5e1', lineHeight: '1.6' }}>
              <div>▸ <strong>Ethernet II</strong>, Src: 00:00:00:00:00:00, Dst: 00:00:00:00:00:00</div>
              <div>▸ <strong>Internet Protocol Version 4</strong>, Src: 127.0.0.1, Dst: 127.0.0.1</div>
              <div>▸ <strong>Transmission Control Protocol</strong>, Src Port: Dynamic, Dst Port: 2121</div>
              {selectedPkt.ascii && (
                <div style={{ marginTop: '8px', color: '#34d399', background: '#020617', padding: '8px', borderRadius: '4px', borderLeft: '3px solid #10b981' }}>
                  <strong>Application Layer Payload:</strong>
                  <div style={{ marginTop: '4px', wordBreak: 'break-all' }}>{selectedPkt.ascii}</div>
                </div>
              )}
            </div>
          </div>

          {/* Pane 3: Hex & ASCII Inspector */}
          <div style={{ background: '#020617', border: '1px solid #334155', borderRadius: '6px', padding: '12px', fontSize: '0.75rem', maxHeight: '250px', overflowY: 'auto' }}>
            <h4 style={{ margin: '0 0 8px 0', color: '#f59e0b', borderBottom: '1px solid #334155', paddingBottom: '4px' }}>
              Hex & ASCII Payload Dump
            </h4>
            <div style={{ marginBottom: '8px', color: '#10b981', wordBreak: 'break-all', fontFamily: 'monospace' }}>
              <span style={{ color: '#64748b' }}>HEX: </span>{selectedPkt.hex}
            </div>
            <div style={{ color: '#38bdf8', wordBreak: 'break-all', fontFamily: 'monospace' }}>
              <span style={{ color: '#64748b' }}>ASCII: </span>{selectedPkt.ascii}
            </div>
          </div>

        </div>
      )}

    </div>
  );
};
  // Initialize state to hold the incoming live SIEM logs array
  const [logs, setLogs] = useState([]);
  // Initialize state to hold macro trend analytics data with default fallback values
  const [trendData, setTrendData] = useState({ 
    // Default total events to zero
    total_events: 0, 
    // Default unique attackers to zero
    unique_attackers: 0, 
    // Default peak hour string
    peak_hour: 'N/A', 
    // Default empty array for top IP addresses
    top_ips: [], 
    // Default empty array for hourly activity trends
    hourly_trends: [], 
    // Default empty array for threat vector categories
    threat_vectors: [], 
    // Default empty array for MITRE ATT&CK data
    mitre_data: [] 
  });
  // Initialize state for the target IP address input in the Rule Engine
  const [ipRule, setIpRule] = useState('');
  // Initialize state for the critical file path input in the File Integrity Monitor
  const [criticalFile, setCriticalFile] = useState('');
  // Initialize state to store the list of actively monitored critical files
  const [observedFiles, setObservedFiles] = useState([]);
  // Initialize state to hold any validation errors related to file inputs
  const [fileError, setFileError] = useState('');
  // Initialize state to store the active firewall rules fetched from the backend
  const [activeRules, setActiveRules] = useState([]);
  // Initialize state to display AI-driven text and color indicators for the top banner
  const [aiInsight, setAiInsight] = useState({
    // Default placeholder text before telemetry arrives
    text: "Gathering baseline telemetry... calculating statistical averages.",
    // Default neutral gray color code
    color: "#6b7280"
  });
  // Initialize state to store exclusively critical and severe threat logs
  const [highThreats, setHighThreats] = useState([]);
  // Initialize state to toggle the visibility of the left-hand ShieldOps sidebar
  const [showShieldOps, setShowShieldOps] = useState(true);
  // Initialize state to hold the results of historical log queries
  const [searchResults, setSearchResults] = useState([]);
  // Initialize state for the IP address search filter parameter
  const [searchIp, setSearchIp] = useState('');
  // Initialize state for the Date/Time search filter parameter
  const [searchDate, setSearchDate] = useState('');
  // Initialize state for the Event Name search filter parameter
  const [searchName, setSearchName] = useState('');
  // Initialize state for the starting date of compliance report generation
  const [reportStart, setReportStart] = useState('');
  // Initialize state for the ending date of compliance report generation
  const [reportEnd, setReportEnd] = useState('');
  // Initialize state for the Threat Level search filter parameter
  const [searchThreat, setSearchThreat] = useState('');
  // Initialize state for the default threat level assigned to new custom rules
  const [ruleThreat, setRuleThreat] = useState('Severe');  
  // Initialize state for the default action assigned to new custom rules
  const [ruleAction, setRuleAction] = useState('Label Only');
  // Initialize state to hold and display active persistent threat alerts
  const [activeFimAlert, setActiveFimAlert] = useState(null);
  // Initialize state to store the specific log object when opening the Deep Forensics modal
  const [forensicsModal, setForensicsModal] = useState(null);
  // Initialize state to act as a simple router managing the active dashboard view
  const [currentView, setCurrentView] = useState('dashboard');
  // Initialize state to control the visibility toggle for the Steganography Modal
  const [isStegoModalOpen, setIsStegoModalOpen] = useState(false);
  // Initialize state to hold the dynamically calculated Security Posture Score
  const [riskScore, setRiskScore] = useState(0);
  // Initialize state to hold the parsed CEF logs uploaded by the user
  const [cefLogs, setCefLogs] = useState([]);
  // Initialize state to filter the CEF logs currently displayed in the table
  const [cefSearchTerm, setCefSearchTerm] = useState('');
  // Initialize state to hold the currently selected diagnostic command
  const [diagCmd, setDiagCmd] = useState('netstat');
  // Initialize state to hold the target parameter for diagnostic commands
  const [diagTarget, setDiagTarget] = useState('');
  // Initialize state to hold and display the terminal output from the diagnostic engine
  const [diagOutput, setDiagOutput] = useState('Select a diagnostic tool and click Execute...');
  // Initialize state to prevent multiple simultaneous diagnostic executions
  const [isDiagRunning, setIsDiagRunning] = useState(false);
  // Initialize state tracking if the inbound blocking checkbox is checked
  const [ruleDirInbound, setRuleDirInbound] = useState(true);
  // Initialize state tracking if the outbound blocking checkbox is checked
  const [ruleDirOutbound, setRuleDirOutbound] = useState(true);
  // Intercept state variables
  const [isIntercepting, setIsIntercepting] = useState(false);
  const [interceptCountdown, setInterceptCountdown] = useState(0);
  // (Add these inside your LogDashboard component, right below your other states)
  const [dismissedAlerts, setDismissedAlerts] = useState({});
  const activeRulesRef = useRef(activeRules);
  const dismissedAlertsRef = useRef(dismissedAlerts);
  // Keep refs synced with state so the WebSocket closure always sees the latest data
  useEffect(() => { activeRulesRef.current = activeRules; }, [activeRules]);
  useEffect(() => { dismissedAlertsRef.current = dismissedAlerts; }, [dismissedAlerts]);
  // Define async function to send execution requests to the backend diagnostic API
  const executeDiagnostic = async () => {
    // Lock the execution button to prevent spamming
    setIsDiagRunning(true);
    // Display a loading message in the simulated terminal
    setDiagOutput(`Executing ${diagCmd}... please wait.`);
    // Start try block for network request
    try {
      // Send POST request containing the chosen command and target
      const res = await fetch('http://127.0.0.1:8000/api/diagnostics', {
        // Specify HTTP POST method
        method: 'POST',
        // Specify JSON content type
        headers: { 'Content-Type': 'application/json' },
        // Stringify the command and target payload
        body: JSON.stringify({ command: diagCmd, target: diagTarget })
      });
      // Parse the JSON response
      const data = await res.json();
      // Render the returned terminal output or a fallback message
      setDiagOutput(data.output || 'No output returned.');
    // Catch fetch errors
    } catch (err) {
      // Display error message in the terminal block
      setDiagOutput('Error communicating with the backend engine.');
    }
    // Unlock the execution button
    setIsDiagRunning(false);
  };
  // Define function to parse locally uploaded CEF formatted text files into UI-ready JSON
  const handleFileUpload = (event) => {
    // Grab the first file from the upload event payload
    const file = event.target.files[0];
    // Return early if no file was selected
    if (!file) return;
    // Instantiate a new native FileReader object
    const reader = new FileReader();
    // Define the callback function when the file finishes loading into memory
    reader.onload = (e) => {
      // Extract the raw text string from the reader result
      const content = e.target.result;
      // Split text by newlines and filter out any lines that aren't valid CEF format
      const lines = content.split('\n').filter(line => line.includes('CEF:0'));
      // Map over the valid lines to construct standard JSON objects
      const parsed = lines.map((line, index) => {
        // Split the CEF log pipe delimiters
        const parts = line.split('|');
        // Return null if the string lacks minimum required CEF fields
        if (parts.length < 8) return null;
        // Parse the raw integer severity score
        const severityRaw = parseInt(parts[6]);
        // Initialize default mapped severity
        let mappedSeverity = 'Low';
        // Map raw score >= 10 to Critical
        if (severityRaw >= 10) mappedSeverity = 'Critical';
        // Map raw score >= 7 to High
        else if (severityRaw >= 7) mappedSeverity = 'High';
        // Map raw score >= 5 to Elevated
        else if (severityRaw >= 5) mappedSeverity = 'Elevated';
        // Rejoin the extension string in case it contained natural pipe characters
        const extension = parts.slice(7).join('|'); 
        // Execute regex to extract the Source IP
        const srcMatch = extension.match(/src=([^ ]+(?: \[[^\]]+\])?)/);
        // Execute regex to extract the Event Message
        const msgMatch = extension.match(/msg=(.+?)(?: end=|$)/);
        // Execute regex to extract the Timestamp
        const endMatch = extension.match(/end=(.+?)$/);
        // Return the clean parsed object
        return {
          // Assign unique index ID
          id: index,
          // Assign mapped UI severity string
          threat_level: mappedSeverity,
          // Assign raw signature name
          name: parts[5],
          // Assign extracted IP or fallback
          ip: srcMatch ? srcMatch[1] : 'Unknown',
          // Assign extracted message or fallback
          event: msgMatch ? msgMatch[1].trim() : 'Unknown Event Data',
          // Assign extracted timestamp or fallback
          timestamp: endMatch ? endMatch[1].trim() : 'Unknown Time'
        };
      // Filter out any lines that resulted in null objects
      }).filter(item => item !== null);
      // Update state with the newly parsed log array
      setCefLogs(parsed);
      // Automatically switch the UI view to the CEF Viewer table
      setCurrentView('cefViewer');
    };
    // Instruct the reader to process the file as text
    reader.readAsText(file);
  };
  // Define a custom Recharts Tooltip component for advanced line chart hovering
  const CustomTooltip = ({ active, payload, label }) => {
    // Verify the tooltip is actively hovered and contains valid payload data
    if (active && payload && payload.length) {
      // Extract the underlying data object from the chart payload
      const data = payload[0].payload;
      // Return a custom styled HTML block
      return (
        // Wrapper container with white background and subtle shadow
        <div style={{ backgroundColor: '#ffffff', padding: '12px', border: '1px solid #e5e7eb', borderRadius: '6px', boxShadow: '0 4px 6px -1px rgba(0,0,0,0.1)', fontSize: '0.75rem', zIndex: 1000 }}>
          {/* Display the timestamp label */}
          <p style={{ margin: '0 0 6px 0', fontWeight: '700', color: '#111827' }}>Time: {label}</p>
          {/* Display the threat severity matching its text color */}
          <p style={{ margin: '0 0 4px 0', fontWeight: '600', color: getBadgeStyle(data.level).color }}>Threat: {data.level}</p>
          {/* Display the source IP address */}
          <p style={{ margin: '0 0 4px 0', color: '#374151' }}>IP: {data.ip}</p>
          {/* Display the event string truncating it if it exceeds width */}
          <p style={{ margin: 0, color: '#6b7280', maxWidth: '250px', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis' }}>Event: {data.event}</p>
        </div>
      );
    }
    // Return null if not active
    return null;
  };
  // Define a helper function mapping threat severity text to specific background and text HEX colors
  const getBadgeStyle = (level) => {
    // Provide a fallback empty string if level is undefined
    const text = level || '';
    // Map Critical to Black
    if (text.includes('Critical')) return { bg: '#111827', color: '#ffffff' };
    // Map Severe to Red
    if (text.includes('Severe')) return { bg: '#fee2e2', color: '#991b1b' };
    // Map High to Orange
    if (text.includes('High')) return { bg: '#ffedd5', color: '#c2410c' };
    // Map Elevated to Yellow
    if (text.includes('Elevated')) return { bg: '#fef9c3', color: '#854d0e' };
    // Map Guarded to Blue
    if (text.includes('Guarded')) return { bg: '#e0f2fe', color: '#075985' };
    // Map Integrity to Purple
    if (text.includes('Integrity')) return { bg: '#f3e8ff', color: '#7e22ce' };
    // Default fallback Low to Green
    return { bg: '#d1fae5', color: '#065f46' }; 
  };
  // Define the core side-effect hook that runs once when the dashboard initially mounts
  useEffect(() => {
    // Define an async function to load all historical baseline data on startup
    const loadHistory = async () => {
      // Start try block for history fetches
      try {
        // Fetch the 20 most recent standard logs
        const response = await fetch('http://127.0.0.1:8000/history');
        // Parse the JSON response
        const historyData = await response.json();
        // Check success flag and array length
        if (historyData.status === 'Success' && historyData.data.length > 0) {
          // Hydrate the main logs state
          setLogs(historyData.data);
        }    
        // Fetch the correlated Notable Incidents
        const threatResponse = await fetch('http://127.0.0.1:8000/high-threats');
        // Parse the JSON response
        const threatData = await threatResponse.json();
        // Check success flag and array length
        if (threatData.status === 'Success' && threatData.data.length > 0) {
          // Hydrate the High Threats state
          setHighThreats(threatData.data);
        }
        // Fetch the list of actively monitored system files
        const filesResponse = await fetch('http://127.0.0.1:8000/critical-files');
        // Parse the JSON response
        const filesData = await filesResponse.json();
        // Check success flag
        if (filesData.status === 'Success') {
            // Hydrate the observed files state
            setObservedFiles(filesData.data);
        }
      // Catch exceptions during startup fetches
      } catch (error) {
        // Log error to console
        console.error("failed to fetch history");
      }
      // Start try block for fetching active firewall rules
      try {
        // Fetch the current rules in memory
        const rulesResponse = await fetch('http://127.0.0.1:8000/rules');
        // Parse the JSON response
        const rulesData = await rulesResponse.json();
        // Check success flag
        if (rulesData.status === 'Success') {
          // Hydrate the active rules state
          setActiveRules(rulesData.data);
        }
      // Catch exceptions
      } catch (error) {
        // Log error to console
        console.error("failed to fetch rules");
      }
    };
    // Execute the history loading function immediately
    loadHistory();
    // Declare the WebSocket variable outside the connection function for cleanup scope
    let socket;
    // Define the function that establishes and maintains the live WebSocket connection
    const connectWebSocket = () => {
      // Instantiate a new native browser WebSocket targeting the backend port
      socket = new WebSocket('ws://localhost:8000/ws/telemetry');
      // Define the event listener that triggers every time the backend sends a new message over the WebSocket
      socket.onmessage = (event) => {
       // Parse the incoming raw JSON string payload from the backend into a usable JavaScript object
        const data = JSON.parse(event.data);
        // Check if the incoming payload contains a calculated risk score (ensuring it isn't undefined)
        if (data.risk_score !== undefined) {
        // Update the React state with the new risk score to instantly reflect on the dashboard UI
           setRiskScore(data.risk_score);
        // Close the risk score check block
        }
        // Evaluate if the payload represents a completely new security log event (handling casing variations)
        if (data.status === 'new' || data.status === 'New') {
        // Trigger a React state update for the main logs table using the previous state to avoid race conditions
          setLogs(prevLogs => {
        // Combine the brand new log with the existing logs, and slice the array to keep only the 15 most recent items
            return [data.log, ...prevLogs].slice(0, 50);
        // Close the functional state update block
          });
        // Create a boolean flag by checking if the log's threat level string contains 'critical' or 'severe' (converted to lowercase for safety)
          const isHighThreat = data.log.threat_level && (data.log.threat_level.toLowerCase().includes('critical') || data.log.threat_level.toLowerCase().includes('severe')); // Check if the boolean flag determined this is a high-priority threat
          if (isHighThreat) {
          // If true, push this log into the dedicated High Threats table state, also capping it at the 15 most recent items
             setHighThreats(prev => [data.log, ...prev].slice(0, 50));
          // Close the high threat check block
          }   
          
          // Safely extract raw IP and auth_event string to prevent undefined crashes when connection closes
          const rawIp = data.log?.ip ? data.log.ip.split(' ')[0] : 'Unknown';
          const authEventStr = data.log?.auth_event || 'Security Event Triggered';
// Search the active rules reference array to see if this specific IP is actively blocked and marked as Severe/Critical
          const ruleMatch = activeRulesRef.current.find(r => r.target_ip === rawIp && (r.threat_level === 'Severe' || r.threat_level === 'Critical'));    
// Evaluate if the alert should trigger the top banner: either it hit a custom rule, OR it is a native High/Critical system threat          
          if (ruleMatch || isHighThreat) {
// Create a composite key to track specific alerts per IP
              const alertKey = `${rawIp}-${authEventStr}`;
// Retrieve the last dismissed timestamp for this specific IP from memory, defaulting to 0 if it has never been dismissed
              const lastDismissed = dismissedAlertsRef.current[rawIp] || 0;
// Calculate if the time elapsed since the last dismissal is less than 600,000 milliseconds (exactly 10 minutes)
              const isDismissedRecently = (Date.now() - lastDismissed) < 600000;  
// Check if the alert is NOT currently in a 10-minute cooldown phase       
              if (!isDismissedRecently) {
// Initialize the banner text with the standard authentication event string provided by the backend
                  let alertText = authEventStr;
// If the backend attached a PCAP file to this log, overwrite the banner text to notify the analyst of the capture
                  if (data.log?.pcap_file) alertText = "[PCAP CAPTURE] Forensic package generated for " + rawIp;
// Update the banner state with an object containing the text, the target IP, and a boolean checking if it is an EDR event (for styling)                 
                  setActiveFimAlert({
              // Assign the evaluated alert text 
                      text: alertText, 
      // Assign the clean IP address so the dismiss button knows exactly which entity to silence
                      ip: rawIp, 
                      alertKey: alertKey,
      // Evaluate if the event description contains 'edr' to apply dark UI styling instead of red
                      isEdr: authEventStr.toLowerCase().includes('edr')
                  // Close the state object payload 
                  });
              }
          }
   // Update the top AI insight banner with the dynamic text and color provided by the backend evaluation engine
          setAiInsight(data.insight);
   // If it is not a new log, but still contains an authentication event payload (like a periodic heartbeat)
        } else if (data.log && data.log.auth_event) {
  // Update the AI insight banner to reflect the current normalized infrastructure status
          setAiInsight(data.insight);
        }
      };
      // Define the event listener triggered if the socket connection is severed
      socket.onclose = () => {
        // Set a timeout to automatically attempt reconnection after exactly 3000ms
        setTimeout(connectWebSocket, 3000);
      };
    };
    // Execute the WebSocket connection function
    connectWebSocket();
    // Return a cleanup function executed when the React component unmounts
    return () => {
      // Verify the socket instance exists
      if (socket) {
        // Nullify the onclose handler to prevent an infinite reconnection loop
        socket.onclose = null; 
        // Manually close the socket connection
        socket.close();
      }
    };
  // Pass an empty dependency array so this effect only runs once
  }, []);
  // Define an asynchronous function triggered when the user clicks Add IP Rule
  const handleAddRule = async () => {
    const cleanIp = ipRule.trim();
    // Abort execution immediately if the IP address input is blank
    if (!ipRule) return;   
    // Initialize standard tracking variable for direction
    let direction = 'Both';
    // Map Inbound checkbox
    if (ruleDirInbound && !ruleDirOutbound) direction = 'Inbound';
    // Map Outbound checkbox
    if (!ruleDirInbound && ruleDirOutbound) direction = 'Outbound';
    // Abort if neither is checked
    if (!ruleDirInbound && !ruleDirOutbound) return; 
    // Begin try block for POST request
    try {
      // Send HTTP POST to backend with rule configuration
      await fetch('http://127.0.0.1:8000/add-rule', {
        // Specify POST method
        method: 'POST',
        // Specify JSON content type
        headers: { 'Content-Type': 'application/json' },
        // Stringify payload
        body: JSON.stringify({ target_ip: cleanIp, action: ruleAction, threat_level: ruleThreat, direction: direction })
      });
      // Fetch updated active rules list
      const rulesResponse = await fetch('http://127.0.0.1:8000/rules');
      // Parse JSON response
      const rulesData = await rulesResponse.json();
      // Confirm success
      if (rulesData.status === 'Success') setActiveRules(rulesData.data);
      // Reset input box
      setIpRule('');
    // Catch exceptions
    } catch (err) {
      // Log errors
      console.error("failed to add rule");
    }
  };
  // Define asynchronous function to delete a rule
  const handleRemoveRule = async (ipToRemove) => {
    // Begin try block
    try {
      // Send HTTP DELETE request targeting IP via URL parameter
      await fetch(`http://127.0.0.1:8000/remove-rule/${encodeURIComponent(ipToRemove)}`, { method: 'DELETE' });
      // Fetch updated rules array
      const rulesResponse = await fetch('http://127.0.0.1:8000/rules');
      // Parse JSON
      const rulesData = await rulesResponse.json();
      // Confirm success
      if (rulesData.status === 'Success') setActiveRules(rulesData.data);
    } catch (err) {
      console.error("failed to remove rule");
    }
  };
  // Define async function to handle in-line threat level updates
  const handleUpdateRule = async (ipToUpdate, newThreat, currentAction) => {
    // Begin try block
    try {
      // Send POST request to overwrite existing rule's threat level
      await fetch('http://127.0.0.1:8000/add-rule', {
        // Specify POST method
        method: 'POST',
        // Specify JSON content type
        headers: { 'Content-Type': 'application/json' },
        // Stringify payload
        body: JSON.stringify({ target_ip: ipToUpdate, action: currentAction, threat_level: newThreat })
      });
      // Fetch updated rules list
      const rulesResponse = await fetch('http://127.0.0.1:8000/rules');
      // Parse JSON
      const rulesData = await rulesResponse.json();
      // Confirm success
      if (rulesData.status === 'Success') {
          // Update UI state
          setActiveRules(rulesData.data);
      }
    // Catch exceptions
    } catch (err) {
      // Log errors
      console.error("failed to update rule");
    }
  };
  // Define async function to execute multi-parameter historical queries
  const handleSearchLogs = async () => {
    // Begin try block
    try {
      // Construct URLSearchParams object to encode query parameters
      const queryParams = new URLSearchParams({
        // Map IP
        ip: searchIp,
        // Map Date
        date: searchDate,
        // Map Name
        name: searchName,
        // Map Threat
        threat_level: searchThreat
      }).toString();  
      // Send GET request with appended parameters
      const response = await fetch(`http://127.0.0.1:8000/search-logs?${queryParams}`);
      // Parse JSON
      const resultData = await response.json();
      // Confirm success
      if (resultData.status === 'Success') {
        // Hydrate search results state
        setSearchResults(resultData.data);
      }
    // Catch exceptions
    } catch (error) {
      // Log failure
      console.error("search query failed");
    }
  };
  // Define function triggering creation of ZIP report
  const handleDownloadReport = () => {
    // Set base API URL
    let url = 'http://127.0.0.1:8000/export-compliance';
    // Check if date boundaries provided
    if (reportStart && reportEnd) {
      // Append URL parameters
      url += `?start_date=${reportStart}&end_date=${reportEnd}`;
    }
    // Open download link in new tab
    window.open(url, '_blank');
  };
  // Define function triggering CEF download
  const handleDownloadCEF = () => {
    // Open CEF export endpoint
    window.open('http://127.0.0.1:8000/export-cef', '_blank');
  };
  // Define function that generates HTML/PDF report
  const handleDownloadCompliancePDF = () => {
    // Open a blank popup window
    const printWindow = window.open('', '_blank');
    // Write literal HTML string directly into popup body
    printWindow.document.write(`
      <html>
        <head>
          <title>Enterprise Compliance Mapping Report</title>
          <style>
            body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; padding: 40px; color: #111827; }
            table { width: 100%; border-collapse: collapse; margin-top: 24px; }
            th, td { border: 1px solid #d1d5db; padding: 14px; text-align: left; font-size: 14px; }
            th { background-color: #f3f4f6; color: #374151; text-transform: uppercase; font-size: 12px; }
            h1 { color: #111827; margin-bottom: 8px; }
            p { color: #6b7280; font-size: 14px; margin-bottom: 32px; }
            .badge { background: #d1fae5; color: #065f46; padding: 4px 8px; border-radius: 4px; font-weight: bold; font-size: 12px; }
            .framework { color: #4f46e5; font-weight: 600; }
          </style>
        </head>
        <body>
          <h1>Enterprise Compliance Control Mapping</h1>
          <p>Generated by ShieldOps SIEM on ${new Date().toLocaleString()}</p>
          <table>
            <thead>
              <tr>
                <th>Platform Engine</th>
                <th>Legal Framework</th>
                <th>Control ID & Mandate</th>
                <th>Audit Status</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><strong>File Integrity Monitoring (FIM)</strong></td>
                <td class="framework">CIS Controls v8</td>
                <td><strong>Control 3.14:</strong> Log Sensitive Data Access</td>
                <td><span class="badge">Compliant</span></td>
              </tr>
              <tr>
                <td><strong>ML Network Anomaly Detection</strong></td>
                <td class="framework">NIST CSF</td>
                <td><strong>DE.CM-1:</strong> Network monitored to detect potential events</td>
                <td><span class="badge">Compliant</span></td>
              </tr>
              <tr>
                <td><strong>Sysmon EDR Kernel Hooks</strong></td>
                <td class="framework">ISO/IEC 27001</td>
                <td><strong>A.12.4.1:</strong> Event Logging (System admin activities must be logged)</td>
                <td><span class="badge">Compliant</span></td>
              </tr>
              <tr>
                <td><strong>Decoy Honeypot Trap (Port 2121)</strong></td>
                <td class="framework">MITRE / NIST</td>
                <td><strong>RS.AN-1:</strong> Incidents are investigated and contained</td>
                <td><span class="badge">Compliant</span></td>
              </tr>
              <tr>
                <td><strong>Failed Login Brute Force Engine</strong></td>
                <td class="framework">PCI-DSS v4.0</td>
                <td><strong>Req 8.3.4:</strong> Limit repeated access attempts (invalid login loops)</td>
                <td><span class="badge">Compliant</span></td>
              </tr>
            </tbody>
          </table>
        </body>
      </html>
    `);
    // Close the document stream
    printWindow.document.close();
    // Force focus
    printWindow.focus();
    // Timeout to ensure CSS fully loads
    setTimeout(() => {
      // Trigger print dialogue
      printWindow.print();
      // Close popup
      printWindow.close();
    }, 250);
  };
  // Create formatted reversed copy of logs array for Recharts
  const chartData = [...logs].reverse().map(log => {
    // Initialize base threat multiplier score
    let score = 1;
    // Extract threat level string
    const level = log?.threat_level || '';
    // Map Critical/Severe to height 5
    if (level.includes('Severe') || level.includes('Critical') || level.includes('Integrity')) score = 5;
    // Map High to height 4
    else if (level.includes('High')) score = 4;
    // Map Elevated to height 3
    else if (level.includes('Elevated')) score = 3;
    // Map Guarded to height 2
    else if (level.includes('Guarded')) score = 2;
    // Map all others to height 1
    else score = 1;   
    // Return formatted data object
    return {
      // Extract time string
      time: log?.timestamp ? log.timestamp.split(' ')[1] : '',
      // Attach score
      threatScore: score,
      // Attach metadata for tooltip
      level: level,
      // Attach IP
      ip: log?.ip || 'Unknown',
      // Attach event string
      event: log?.auth_event || 'No Event'
    };
  });
  // Execute Main Component Return
  return (
    // Create master wrapper flex container locking height to 100vh
    <div
  style={{
    display: 'flex',
    height: '100vh',
    fontFamily: 'system-ui, sans-serif',
    backgroundColor: '#f9fafb',
    color: '#111827',
    margin: 0,
    position: 'relative'
  }}
>
      {/* Floating absolute button to toggle sidebar visibility */}
      <button 
        // Swap boolean state
        onClick={() => setShowShieldOps(!showShieldOps)} 
        // Apply absolute styling
        style={{ position: 'absolute', top: '16px', left: showShieldOps ? '290px' : '16px', zIndex: 1000, padding: '8px 16px', backgroundColor: '#4f46e5', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontWeight: '600', transition: 'left 0.3s ease' }}>
        {/* Toggle label dynamically */}
        {showShieldOps ? 'Hide ShieldOps' : 'Show ShieldOps'}
      </button>
      {(typeof data !== "undefined" && data?.anomaly_detected) && ( /* check anomaly condition safely without breaking component scope */
  <div style={{ margin: "10px" }}> {/* container wrapper element */}
    <button onClick={() => window.open("http://127.0.0.1:8000/api/pcap/download", "_blank")} style={{ padding: "8px", background: "red", color: "white" }}> {/* action download button */}
      {"download 30s anomaly pcap"} {/* button display label */}
    </button> {/* closing button tag */}
  </div> 
)} {/* closing check block */}
      {/* Conditionally render ShieldOps sidebar */}
      {showShieldOps && (
        // Define sidebar container
        <div style={{ width: '240px', boxSizing: 'border-box', backgroundColor: '#ffffff', borderRight: '1px solid #e5e7eb', padding: '24px', paddingTop: '60px', display: 'flex', flexDirection: 'column', height: '100vh', overflowY: 'auto' }}>
          {/* Sidebar Title */}
          <h2 style={{ fontSize: '1.25rem', fontWeight: '600', marginBottom: '24px' }}>ShieldOps</h2>         
          {/* Rule Engine container */}
          <div style={{ marginBottom: '32px' }}>
            {/* Rule Engine header */}
            <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase', marginBottom: '12px' }}>Rule Engine</h3>           
            {/* IP input */}
            <input
              type="text"
              value={ipRule}
              onChange={(e) => setIpRule(e.target.value)}
              style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', marginBottom: '8px', fontSize: '0.875rem' }}
            />           
            {/* Action select dropdown */}
            <select
              value={ruleAction}
              onChange={(e) => setRuleAction(e.target.value)}
              style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', marginBottom: '8px', fontSize: '0.875rem' }}
            >
              {/* Passive option */}
              <option value="Label Only">Label Only (Passive)</option>
              {/* Active block option */}
              <option value="Block at Firewall">Block at OS Firewall (Active)</option>
            </select>           
            {/* Severity select dropdown */}
            <select
              value={ruleThreat}
              onChange={(e) => setRuleThreat(e.target.value)}
              style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', marginBottom: '12px', fontSize: '0.875rem' }}
            >
              {/* Severity options */}
              <option value="Low">Low</option>
              <option value="Guarded">Guarded</option>
              <option value="Elevated">Elevated</option>
              <option value="High">High</option>
              <option value="Severe">Severe</option>
              <option value="Critical">Critical</option>
            </select>           
            {/* Conditionally render direction checkboxes if blocking */}
            {ruleAction === 'Block at Firewall' && (
              // Checkbox container
              <div style={{ display: 'flex', gap: '12px', marginBottom: '16px', padding: '8px', backgroundColor: '#f9fafb', borderRadius: '6px', border: '1px solid #e5e7eb' }}>
                {/* Inbound label */}
                <label style={{ fontSize: '0.75rem', fontWeight: '600', color: '#374151', display: 'flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
                  <input type="checkbox" checked={ruleDirInbound} onChange={(e) => setRuleDirInbound(e.target.checked)} />
                  Inbound (Ingress)
                </label>
                {/* Outbound label */}
                <label style={{ fontSize: '0.75rem', fontWeight: '600', color: '#374151', display: 'flex', alignItems: 'center', gap: '6px', cursor: 'pointer' }}>
                  <input type="checkbox" checked={ruleDirOutbound} onChange={(e) => setRuleDirOutbound(e.target.checked)} />
                  Outbound (Egress)
                </label>
              </div>
            )}           
            {/* Add Rule Button */}
            <button
              onClick={handleAddRule}
              style={{ width: '100%', backgroundColor: '#4f46e5', color: '#ffffff', padding: '8px 12px', border: 'none', borderRadius: '6px', fontWeight: '500', cursor: 'pointer', fontSize: '0.875rem' }}
            >
              Add IP Rule
            </button>
          </div>         
          {/* Active Rules List */}
          <div>
            {/* Active Rules Header */}
            <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase', marginBottom: '12px' }}>Active Rules</h3>
            {/* Check if array is empty */}
            {activeRules.length === 0 ? (
              // Display empty text
              <p style={{ fontSize: '0.875rem', color: '#9ca3af' }}>No rules configured.</p>
            ) : (
              // Render unordered list
              <ul style={{ listStyle: 'none', padding: 0, margin: 0 }}>
                {/* Map over active rules */}
                {activeRules.map((rule, idx) => (
                  // List item container
                  <li key={idx} style={{ display: 'flex', flexDirection: 'column', gap: '24px', padding: '12px', backgroundColor: '#f3f4f6', borderRadius: '6px', marginBottom: '12px', fontSize: '0.75rem', fontWeight: '500' }}>                    
                    {/* Inner wrapper */}
                    <div>
                      {/* Display IP */}
                      <span style={{ display: 'block', color: '#111827', fontWeight: '700' }}>{rule.target_ip}</span>
                      {/* Display severity badge */}
                      <span style={{ display: 'block', color: getBadgeStyle(rule.threat_level).color }}>{rule.threat_level}</span>
                      {/* Display rule configuration */}
                      <span style={{ display: 'block', color: '#6b7280', fontSize: '0.65rem', textTransform: 'uppercase', marginTop: '4px' }}>
                        Mode: {rule.action || 'Label Only'}
                        {rule.action === 'Block at Firewall' && ` | Dir: ${rule.direction || 'Both'}`}
                      </span>
                    </div>
                    {/* Update Rule Dropdown */}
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
                      {/* Severity mapping options */}
                      <option value="Low">Low</option>
                      <option value="Guarded">Guarded</option>
                      <option value="Elevated">Elevated</option>
                      <option value="High">High</option>
                      <option value="Severe">Severe</option>
                      <option value="Critical">Critical</option>
                    </select>
                    {/* Remove Rule Button */}
                    <button onClick={() => handleRemoveRule(rule.target_ip)} style={{ backgroundColor: '#fee2e2', color: '#991b1b', border: 'none', borderRadius: '4px', padding: '4px 8px', cursor: 'pointer', fontWeight: '600' }}>X</button>
                  </li>
                ))}
              </ul>
            )}
          </div>         
          {/* Critical Files Tracker */}
          <div style={{ marginTop: '32px' }}>
            {/* Header */}
            <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase', marginBottom: '12px' }}>Critical Files</h3>
            {/* Path input */}
            <input 
              type="text" 
              value={criticalFile}
              onChange={(e) => setCriticalFile(e.target.value)}
              placeholder="D:\DevSecOps_Platform\backend\secure_config.txt" 
              style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', marginBottom: '8px', fontSize: '0.875rem' }} 
            />
            {/* Submit file button */}
            <button 
              onClick={async () => {
                // Clear old errors
                setFileError(''); 
                // Only fetch if valid string
                if(criticalFile) {
                  // Try block
                  try {
                    // Send POST request
                    const res = await fetch('http://127.0.0.1:8000/add-critical-file', { 
                        method: 'POST', 
                        body: JSON.stringify({path: criticalFile}), 
                        headers: {'Content-Type': 'application/json'}
                    });
                    // Parse response
                    const data = await res.json();
                    // Check if API threw error
                    if (data.status === 'Error') {
                        // Display error
                        setFileError(data.message); 
                    } else {
                        // Refetch list
                        const listRes = await fetch('http://127.0.0.1:8000/critical-files');
                        const listData = await listRes.json();
                        // Update state
                        if (listData.status === 'Success') {
                            setObservedFiles(listData.data);
                        }
                        // Clear input
                        setCriticalFile('');
                    }
                  // Catch fetch failure
                  } catch (err) {
                    setFileError('server connection failed');
                  }
                }
              }} 
              style={{ width: '100%', padding: '8px', backgroundColor: '#059669', color: 'white', border: 'none', borderRadius: '6px', fontWeight: '500', cursor: 'pointer', fontSize: '0.875rem' }}
            >
              Observe File
            </button>                      
            {/* Render file errors */}
            {fileError && (
                <p style={{ color: '#dc2626', fontSize: '0.75rem', marginTop: '8px', fontWeight: '500' }}>{fileError}</p>
            )}          
            {/* Render list of observed files */}
            {observedFiles.length > 0 && (
              // Unordered list wrapper
              <ul style={{ listStyle: 'none', padding: 0, margin: '16px 0 0 0' }}>
                {/* Map over strings */}
                {observedFiles.map((file, idx) => (
                  // List item
                  <li key={idx} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px', backgroundColor: '#f3f4f6', borderRadius: '6px', marginBottom: '8px', fontSize: '0.75rem', wordBreak: 'break-all' }}>
                    {/* Render file path */}
                    <span style={{ color: '#111827', fontWeight: '600', marginRight: '8px' }}>{file}</span>
                    {/* Render remove button */}
                    <button 
                      onClick={async () => {
                        // Try block
                        try {
                          // Post removal
                          await fetch('http://127.0.0.1:8000/remove-critical-file', {
                              method: 'POST',
                              body: JSON.stringify({path: file}),
                              headers: {'Content-Type': 'application/json'}
                          });
                          // Splice from state
                          setObservedFiles(observedFiles.filter(f => f !== file));
                        // Catch error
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
      {/* Primary Dashboard Content Area */}
      <div style={{ flex: 1, padding: '40px', overflowY: 'auto' }}>      
        {/* Render back button when away from main dashboard */}
        {currentView !== 'dashboard' && (
          <button onClick={() => setCurrentView('dashboard')} style={{ marginBottom: '24px', padding: '8px 16px', backgroundColor: '#374151', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '0.875rem', fontWeight: '600' }}>
            Back to Main Dashboard
          </button>
        )}
        {/* main dashboard view */}
        {currentView === 'dashboard' && (
          <>
            {/* Title Container */}
            <div style={{ marginBottom: '24px' }}>
              <h1 style={{ fontSize: '1.875rem', fontWeight: '700', marginBottom: '8px' }}>Runtime Analytics & AI Insights</h1>
            </div>           
            {/* Conditional rendering for the critical Persistent Threat Banner */}
            {activeFimAlert && (
              <div style={{ backgroundColor: activeFimAlert.isEdr ? '#111827' : '#dc2626', color: '#ffffff', padding: '16px', borderRadius: '8px', marginBottom: '24px', fontWeight: '700', fontSize: '1rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', boxShadow: '0 4px 6px -1px rgba(0, 0, 0, 0.1)', border: activeFimAlert.isEdr ? '1px solid #374151' : 'none' }}>
                <span> [ALERT] {activeFimAlert.text}</span>
                <button 
                  onClick={() => {
                    // Suppress this SPECIFIC alert for this IP, not all alerts from this IP
                    if (activeFimAlert.alertKey) {
                      setDismissedAlerts(prev => ({ ...prev, [activeFimAlert.alertKey]: Date.now() }));
                    }
                    setActiveFimAlert(null);
                  }} 
                  style={{ background: 'transparent', border: '1px solid #ffffff', color: '#ffffff', padding: '6px 16px', borderRadius: '4px', cursor: 'pointer', fontWeight: '600' }}
                >     
                  Dismiss Alert
                </button>
              </div>
            )}
            {/* Top row containing Insight Analysis Card and Live Threat Line Chart */}
            <div style={{ display: 'flex', gap: '24px', marginBottom: '24px', height: '250px' }}>
              {/* Insight Text Card */}
              <div style={{ flex: 1, backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', padding: '24px', boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.1)', display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
                {/* Upper block */}
                <div>
                  {/* Header */}
                  <h3 style={{ fontSize: '1rem', fontWeight: '600', color: '#111827', marginBottom: '12px' }}>Automated Threat Analysis</h3>
                  {/* Dynamic Insight text */}
                  <p style={{ fontSize: '0.875rem', color: aiInsight.color, lineHeight: '1.5', fontWeight: aiInsight.color === '#dc2626' ? '700' : '400' }}>
                    {aiInsight.text}
                  </p>
                </div>
                {/* Bottom row displaying numerical Security Posture Score */}
                <div style={{ marginTop: '16px', display: 'flex', alignItems: 'center', justifyContent: 'space-between', borderTop: '1px solid #e5e7eb', paddingTop: '16px' }}>
                  {/* Score Label */}
                  <span style={{ fontSize: '0.875rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Security Posture Score</span>
                  {/* Score Number dynamically colored */}
                  <span style={{ fontSize: '1.875rem', fontWeight: '800', color: riskScore <= 40 ? '#dc2626' : riskScore <= 70 ? '#ea580c' : '#059669' }}>
                    {riskScore} / 100
                  </span>
                </div>
              </div>             
              {/* Recharts Interactive Line Chart */}
              <div style={{ flex: 2, backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', padding: '24px', boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.1)' }}>
                 {/* Chart Title */}
                 <h3 style={{ fontSize: '1rem', fontWeight: '600', color: '#111827', marginBottom: '12px' }}>Live Threat Severity</h3>
                 {/* Recharts responsive wrapper auto-scaling */}
                 <ResponsiveContainer width="100%" height="80%">
                    <LineChart data={chartData}>
                      {/* Grid definition */}
                      <CartesianGrid strokeDasharray="3 3" vertical={false} stroke="#e5e7eb" />
                      {/* X-Axis mapping time */}
                      <XAxis dataKey="time" tick={{ fontSize: 12, fill: '#6b7280' }} />
                      {/* Y-Axis mapping scores mapped to string labels */}
                      <YAxis domain={[1, 5]} ticks={[1, 2, 3, 4, 5]} tickFormatter={(val) => ['Low', 'Guarded', 'Elevated', 'High', 'Severe'][val - 1]} tick={{ fontSize: 12, fill: '#6b7280' }} />
                      {/* Tooltip instantiation */}
                      <Tooltip content={<CustomTooltip />} />
                      {/* Line configuration */}
                      <Line type="monotone" dataKey="threatScore" stroke="#4f46e5" strokeWidth={2} dot={{ r: 4, fill: '#4f46e5' }} />
                    </LineChart>
                 </ResponsiveContainer>
              </div>
            </div>            
            {/* live data table */}
<div style={{ backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.1)', overflow: 'hidden' }}>
  <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>
    {/* Table Headers */}
    <thead style={{ backgroundColor: '#f9fafb', borderBottom: '1px solid #e5e7eb' }}>
      <tr>
        <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Timestamp</th>
        <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Source IP</th>
        <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Authentication Event</th>
        <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Threat Level (CIS)</th>
      </tr>
    </thead>
    {/* Table Body populated via iteration */}
    <tbody>
      {/* Handle empty state before first log arrives */}
      {logs.length === 0 ? (
        <tr><td colSpan="4" style={{ padding: '24px', textAlign: 'center', color: '#6b7280', fontSize: '0.875rem' }}>Awaiting telemetry...</td></tr>
      ) : (
        // Map through active logs array
        logs.map((log, index) => (
          // Render row
          <tr key={index} style={{ borderBottom: '1px solid #e5e7eb', backgroundColor: '#ffffff' }}>
            {/* Timestamp Data */}
            <td style={{ padding: '16px 24px', fontSize: '0.875rem', color: '#374151' }}>{log.timestamp}</td>
            {/* Source IP Data */}
            <td style={{ padding: '16px 24px', fontSize: '0.875rem', fontWeight: '500', color: '#111827' }}>{log.ip}</td>
            {/* Interactive cell containing description and dynamically rendered action buttons */}
            <td style={{ padding: '16px 24px', fontSize: '0.875rem', color: '#4b5563' }}>
              {/* Create a single clean flex column container for the text and buttons */}
              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', alignItems: 'flex-start' }}>
                {/* Render the core authentication event description text */}
                <span>{log.auth_event}</span>
                {/* Create a horizontal flex row container for the dynamic action buttons */}
                <div style={{ display: 'flex', gap: '8px', marginTop: '4px' }}>
                  {/* Conditionally render forensics button if available */}
                  {log.forensics && (
                    <button onClick={() => setForensicsModal(log)} style={{ padding: '4px 12px', backgroundColor: '#111827', color: '#ffffff', border: 'none', borderRadius: '4px', fontSize: '0.75rem', cursor: 'pointer', fontWeight: '600' }}>
                      [View] Forensics
                    </button>
                  )}
                  {/* Conditionally render pcap anchor tag if available */}
                  {log.pcap_file && (
                    <PcapDownloadButton filename={log.pcap_file} />
                  )}
                </div>
              </div>
            </td> 
            {/* Threat level styled cell */}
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
            {/* Sub-Header Row containing Routing Buttons and Global Actions */}
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: '40px', marginBottom: '16px', flexWrap: 'wrap', gap: '16px' }}>
                <h3 style={{ fontSize: '1.125rem', fontWeight: '700', color: '#111827', margin: 0 }}>Advanced Historical Log Search</h3>                
                {/* Container for Report Export utilities */}
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', backgroundColor: '#f9fafb', padding: '8px', borderRadius: '8px', border: '1px solid #e5e7eb' }}>
                    <span style={{ fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase' }}>Report Range:</span>
                    {/* Start Date Input */}
                    <input type="date" value={reportStart} onChange={(e) => setReportStart(e.target.value)} style={{ padding: '6px', fontSize: '0.75rem', borderRadius: '4px', border: '1px solid #d1d5db' }} />
                    <span style={{ fontSize: '0.75rem', color: '#6b7280' }}>to</span>
                    {/* End Date Input */}
                    <input type="date" value={reportEnd} onChange={(e) => setReportEnd(e.target.value)} style={{ padding: '6px', fontSize: '0.75rem', borderRadius: '4px', border: '1px solid #d1d5db' }} />
                    {/* Zip Export Button */}
                    <button onClick={handleDownloadReport} style={{ padding: '8px 16px', backgroundColor: '#059669', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '0.75rem', fontWeight: '600' }}>
                        Export Auditable ZIP Package
                    </button>
                    {/* CEF Export Button */}
                    <button onClick={handleDownloadCEF} style={{ padding: '8px 16px', backgroundColor: '#2563eb', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '0.75rem', fontWeight: '600' }}>
                        Export CEF Logs
                    </button>
                    {/* PDF Export Button */}
                    <button onClick={handleDownloadCompliancePDF} style={{ padding: '8px 16px', backgroundColor: '#db2777', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '0.75rem', fontWeight: '600', marginLeft: '8px' }}>
                        Export Compliance PDF
                    </button>
                    {/* CEF Ingestion File Input Trigger */}
                    <label style={{ padding: '8px 16px', backgroundColor: '#8b5cf6', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '0.75rem', fontWeight: '600', marginLeft: '8px' }}>
                      Upload & Analyze CEF
                      {/* Hidden file input bound to handleFileUpload */}
                      <input type="file" accept=".cef,.txt,.log" style={{ display: 'none' }} onChange={handleFileUpload} />
                    </label>
                </div>
                {/* Container for application router buttons */}
                <div>
                    {/* Trends Router Button */}
                    <button onClick={async () => { 
                        // Fetch fresh trend data
                        const res = await fetch('http://127.0.0.1:8000/trends');
                        const data = await res.json();
                        // Populate state if fetch succeeded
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
                        // Swap UI view
                        setCurrentView('trends'); 
                    }} style={{ padding: '8px 16px', backgroundColor: '#4f46e5', color: '#fff', border: 'none', borderRadius: '6px', marginRight: '8px', cursor: 'pointer', fontSize: '0.75rem', fontWeight: '600' }}> View Trend Dashboards</button> 
                    {/* Navigation button to switch the UI view to the Wireshark packet inspector */}
                    <button 
                      onClick={() => setCurrentView('wireshark')} 
                      style={{ 
                        padding: '8px 16px', 
                        backgroundColor: '#0284c7', 
                        color: '#fff', 
                        border: 'none', 
                        borderRadius: '6px', 
                        marginLeft: '8px', 
                        cursor: 'pointer', 
                        fontSize: '0.75rem', 
                        fontWeight: '600' 
                      }}>
                      Wireshark Packet Inspector
                    </button>                
                    {/* History Router Button */}
                    <button onClick={async () => { 
                        // Fetch historical logs
                        const res = await fetch('http://127.0.0.1:8000/history');
                        const data = await res.json();
                        if (data.status === 'Success') setSearchResults(data.data);
                        // Swap UI view
                        setCurrentView('fullHistory'); 
                    }} style={{ padding: '8px 16px', backgroundColor: '#374151', color: '#fff', border: 'none', borderRadius: '6px', marginRight: '8px', cursor: 'pointer', fontSize: '0.75rem' }}>View Entire Historical Database Page</button>                 
                    {/* High Threats Router Button */}
                    <button onClick={async () => { 
                        // Fetch high threat logs specifically
                        const res = await fetch('http://127.0.0.1:8000/high-threats');
                        const data = await res.json();
                        if (data.status === 'Success') setSearchResults(data.data);
                        // Swap UI view
                        setCurrentView('fullHighThreats'); 
                    }} style={{ padding: '8px 16px', backgroundColor: '#991b1b', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '0.75rem' }}>View Entire High Threats Database Page</button>                   
                    {/* Router button for GRC matrix */}
                    <button onClick={() => setCurrentView('compliance')} style={{ padding: '8px 16px', backgroundColor: '#059669', color: '#fff', border: 'none', borderRadius: '6px', marginLeft: '8px', cursor: 'pointer', fontSize: '0.75rem', fontWeight: '600' }}>
                      View GRC / Compliance Matrix
                    </button>                    
                    {/* Button invoking Steganography modal overlay */}
                    <button 
                      onClick={() => setIsStegoModalOpen(true)} 
                      style={{ 
                        padding: '8px 16px', 
                        backgroundColor: '#111827', 
                        color: '#fff', 
                        border: 'none', 
                        borderRadius: '6px', 
                        marginLeft: '8px', 
                        cursor: 'pointer', 
                        fontSize: '0.75rem', 
                        fontWeight: '600' 
                      }}>
                      Payload Tool
                    </button>
                    {/* Router button for diagnostics panel */}
                    <button 
                    onClick={() => setCurrentView('diagnostics')} 
                    style={{ 
                      padding: '8px 16px', 
                      backgroundColor: '#0ea5e9', 
                      color: '#fff', 
                      border: 'none', 
                      borderRadius: '6px', 
                      marginLeft: '8px', 
                      cursor: 'pointer', 
                      fontSize: '0.75rem', 
                      fontWeight: '600' 
                      }}>
                        Forensics Tools
                        </button>          
                    {/* Global instance of Stego modal, renders conditionally based on isOpen prop */}
                    <SteganographyModal 
                      isOpen={isStegoModalOpen} 
                      onClose={() => setIsStegoModalOpen(false)} 
                    />                   
                </div>
            </div>
          </>
        )}
        {/* Dynamic header title switching based on currentView state */}
        {currentView !== 'dashboard' && (
          <h1 style={{ fontSize: '1.875rem', fontWeight: '700', marginBottom: '24px', color: currentView === 'fullHighThreats' ? '#dc2626' : '#111827' }}>
            {currentView === 'fullHistory' ? 'Entire Historical Log Database' : 
            currentView === 'trends' ? 'Macro Trend Analytics' : 
     currentView === 'cefViewer' ? 'External SIEM / CEF Ingestion Engine' : 
     currentView === 'compliance' ? 'Enterprise GRC & Compliance Matrix' : 
     currentView === 'diagnostics' ? 'System Forensics & Incident Response' :
     (currentView === 'wireshark' || currentView === 'wiresharkResults') ? 'PCAP Packet Inspector (Wireshark Mode)' :
     'Critical & High Threats Log Database'}
  </h1>
)}
        {/* CEF view */}
        {currentView === 'cefViewer' && (
          // Main wrapper for CEF View
          <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
            {/* Top Stat KPI row */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '16px' }}>
              {/* Total Ingested logs box */}
              <div style={{ backgroundColor: '#ffffff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.05)' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Total Ingested Logs</span>
                <h2 style={{ fontSize: '1.75rem', fontWeight: '800', color: '#111827', margin: '8px 0 0 0' }}>{cefLogs.length}</h2>
              </div>
              {/* Critical Alerts box */}
              <div style={{ backgroundColor: '#ffffff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.05)' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Critical / High Alerts</span>
                <h2 style={{ fontSize: '1.75rem', fontWeight: '800', color: '#dc2626', margin: '8px 0 0 0' }}>
                  {/* Filter calculation for KPI block */}
                  {cefLogs.filter(l => l.threat_level === 'Critical' || l.threat_level === 'High').length}
                </h2>
              </div>
              {/* Unique Source IPs box */}
              <div style={{ backgroundColor: '#ffffff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.05)' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Unique External Sources</span>
                <h2 style={{ fontSize: '1.75rem', fontWeight: '800', color: '#4f46e5', margin: '8px 0 0 0' }}>
                  {/* Calculate distinct IPs using a JavaScript Set */}
                  {new Set(cefLogs.map(l => l.ip)).size}
                </h2>
              </div>
            </div>
            {/* Split row: Pie Chart and Search Input */}
            <div style={{ display: 'flex', gap: '24px', height: '280px' }}>
               {/* Pie Chart container */}
               <div style={{ flex: 1, backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', padding: '20px', boxShadow: '0 1px 3px rgba(0, 0, 0, 0.1)' }}>
                 <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#111827', marginBottom: '8px', textTransform: 'uppercase' }}>Ingested Threat Distribution</h3>
                 {/* Auto-scaling container for pie chart */}
                 <ResponsiveContainer width="100%" height="85%">
                    <PieChart>
                      {/* Define pie sectors dynamically pulling counts from cefLogs state */}
                      <Pie 
                        data={[
                          { name: 'Critical', value: cefLogs.filter(l => l.threat_level === 'Critical').length, fill: '#111827' },
                          { name: 'High', value: cefLogs.filter(l => l.threat_level === 'High').length, fill: '#ea580c' },
                          { name: 'Elevated', value: cefLogs.filter(l => l.threat_level === 'Elevated').length, fill: '#d97706' },
                          { name: 'Low', value: cefLogs.filter(l => l.threat_level === 'Low').length, fill: '#059669' }
                        ].filter(d => d.value > 0)} 
                        cx="50%" cy="50%" innerRadius={50} outerRadius={80} paddingAngle={4} dataKey="value">
                        {/* Map over available data segments to color cells */}
                        { [
                          { name: 'Critical', value: cefLogs.filter(l => l.threat_level === 'Critical').length, fill: '#111827' },
                          { name: 'High', value: cefLogs.filter(l => l.threat_level === 'High').length, fill: '#ea580c' },
                          { name: 'Elevated', value: cefLogs.filter(l => l.threat_level === 'Elevated').length, fill: '#d97706' },
                          { name: 'Low', value: cefLogs.filter(l => l.threat_level === 'Low').length, fill: '#059669' }
                        ].filter(d => d.value > 0).map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={entry.fill} />
                        ))}
                      </Pie>
                      {/* Attach generic tooltip component */}
                      <Tooltip contentStyle={{ borderRadius: '8px' }} />
                      {/* Attach legend */}
                      <Legend wrapperStyle={{ fontSize: '0.75rem', paddingTop: '10px' }} />
                    </PieChart>
                 </ResponsiveContainer>
               </div>
               {/* Quick search filter box mapped to CEF Viewer table */}
               <div style={{ flex: 1.5, backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', padding: '20px', boxShadow: '0 1px 3px rgba(0, 0, 0, 0.1)', display: 'flex', flexDirection: 'column', justifyContent: 'center' }}>
                 {/* Input Header */}
                 <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#111827', marginBottom: '12px', textTransform: 'uppercase' }}>Quick Local Filter</h3>
                 {/* Input Instructions */}
                 <p style={{ fontSize: '0.875rem', color: '#6b7280', marginBottom: '16px' }}>Instantly search the ingested logs in your browser memory by IP, Event Name, or Timestamp.</p>
                 {/* Search Field */}
                 <input 
                   type="text" 
                   value={cefSearchTerm} 
                   onChange={(e) => setCefSearchTerm(e.target.value)} 
                   placeholder="e.g., Fastly, 192.168, or EDR ALERT" 
                   style={{ width: '100%', boxSizing: 'border-box', padding: '12px 16px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '1rem' }} 
                 />
               </div>
            </div>
            {/* Extracted Parsed Logs Table Container */}
            <div style={{ backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.1)', overflow: 'hidden', marginBottom: '40px' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>
                {/* Table Header Row */}
                <thead style={{ backgroundColor: '#f3f4f6', borderBottom: '1px solid #e5e7eb' }}>
                  <tr>
                    <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase' }}>Time (Ingested)</th>
                    <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase' }}>Source Address / Entity</th>
                    <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase' }}>Event Details</th>
                    <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase' }}>Parsed Threat Level</th>
                  </tr>
                </thead>
                <tbody>
                  {/* Handle empty CEF dataset state */}
                  {cefLogs.length === 0 ? (
                    <tr><td colSpan="4" style={{ padding: '24px', textAlign: 'center', color: '#9ca3af', fontSize: '0.875rem' }}>No valid CEF logs found in the uploaded file.</td></tr>
                  ) : (
                    // Run filter algorithm against mapped values before rendering rows
                    cefLogs
                      .filter(log => {
                        // Cast query to lowercase string to perform case-insensitive partial match
                        const term = cefSearchTerm.toLowerCase();
                        return (
                          log.ip.toLowerCase().includes(term) || 
                          log.event.toLowerCase().includes(term) || 
                          log.timestamp.toLowerCase().includes(term) ||
                          log.threat_level.toLowerCase().includes(term)
                        );
                      })
                      .map((log) => (
                      // Render rows dynamically
                      <tr key={log.id} style={{ borderBottom: '1px solid #e5e7eb', backgroundColor: '#ffffff' }}>
                        {/* Time Cell */}
                        <td style={{ padding: '16px 24px', fontSize: '0.875rem', color: '#374151' }}>{log.timestamp}</td>
                        {/* IP Cell */}
                        <td style={{ padding: '16px 24px', fontSize: '0.875rem', fontWeight: '500', color: '#111827' }}>{log.ip}</td>
                        {/* Details Cell */}
                        <td style={{ padding: '16px 24px', fontSize: '0.875rem', color: '#4b5563' }}>{log.event}</td>
                        {/* Level Badge Cell */}
                        <td style={{ padding: '16px 24px' }}>
                          {/* Span styled with generic badge class mimicking getBadgeStyle object */}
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
          </div>
        )}
        {/*trends dashboard view */}
        {currentView === 'trends' && (
          // Wrapper for trends UI
          <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>           
            {/*top row: kpi metrics cards */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '16px' }}>
              {/* Card 1: Telemetry volume */}
              <div style={{ backgroundColor: '#ffffff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.05)' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Total Telemetry Events</span>
                <h2 style={{ fontSize: '1.75rem', fontWeight: '800', color: '#111827', margin: '8px 0 0 0' }}>{trendData.total_events}</h2>
              </div>
              {/* Card 2: IP distinct counts */}
              <div style={{ backgroundColor: '#ffffff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.05)' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Unique External IPs</span>
                <h2 style={{ fontSize: '1.75rem', fontWeight: '800', color: '#ef4444', margin: '8px 0 0 0' }}>{trendData.unique_attackers}</h2>
              </div>
              {/* Card 3: Hour string */}
              <div style={{ backgroundColor: '#ffffff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.05)' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Peak Activity Hour</span>
                <h2 style={{ fontSize: '1.75rem', fontWeight: '800', color: '#4f46e5', margin: '8px 0 0 0' }}>{trendData.peak_hour}</h2>
              </div>
              {/* Card 4: Status string */}
              <div style={{ backgroundColor: '#ffffff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.05)' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: '600', color: '#6b7280', textTransform: 'uppercase' }}>Threat Engine Status</span>
                <h2 style={{ fontSize: '1.25rem', fontWeight: '700', color: '#059669', margin: '12px 0 0 0' }}>ACTIVE (6 Vectors)</h2>
              </div>
            </div>
            {/* middle row: top ips & hourly heatmap */}
            <div style={{ display: 'flex', gap: '24px', height: '320px' }}>
               {/* Left Half: Horizontal Bar Chart of IPs */}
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
               {/* Right Half: Vertical Bar Chart of Activity over Time */}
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
            {/* bottom row: vector breakdown & MITRE ATT&CK breakdown */}
            <div style={{ display: 'flex', gap: '24px', height: '340px' }}>
               {/* Left Half: Pie Chart for Vector Categories */}
               <div style={{ flex: 1, backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', padding: '20px', boxShadow: '0 1px 3px rgba(0, 0, 0, 0.1)' }}>
                 <h3 style={{ fontSize: '0.875rem', fontWeight: '600', color: '#111827', marginBottom: '8px', textTransform: 'uppercase' }}>Threat Vector Categories</h3>
                 <ResponsiveContainer width="100%" height="85%">
                    <PieChart>
                      <Pie data={trendData.threat_vectors || []} cx="50%" cy="50%" innerRadius={50} outerRadius={80} paddingAngle={4} dataKey="value">
                        {/* Define explicit HEX colors for each specific vector category dynamically */}
                        {(trendData.threat_vectors || []).map((entry, index) => (
                          <Cell key={`cell-${index}`} fill={['#dc2626', '#ea580c', '#f59e0b', '#8b5cf6', '#10b981', '#6b7280'][index % 6]} />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={{ borderRadius: '8px' }} />
                      <Legend wrapperStyle={{ fontSize: '0.75rem', paddingTop: '10px' }} />
                    </PieChart>
                 </ResponsiveContainer>
               </div>              
               {/* Right Half: Vertical Bar Chart for MITRE TTPs */}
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
        {/* Conditionally render the file upload dropzone when currentView is set to 'wireshark' */}
        {currentView === 'wireshark' && (
  <div style={{ backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', padding: '24px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)' }}>
    <h2 style={{ fontSize: '1.25rem', fontWeight: '700', marginBottom: '16px' }}>PCAP Packet Inspector (Wireshark Mode)</h2>
    <p style={{ fontSize: '0.875rem', color: '#6b7280', marginBottom: '20px' }}>Upload a `.pcapng` file or click below to perform a live 1-minute intercept directly from the dashboard.</p>    
    <div style={{ display: 'flex', gap: '16px', flexWrap: 'wrap', alignItems: 'center' }}>
      {/* 1-Click Live Intercept Button (Single-Flight + Live Countdown) */}
      <button
        disabled={isIntercepting}
        onClick={async () => {
          setIsIntercepting(true);
          setInterceptCountdown(60);         
          try {
            const res = await fetch('http://127.0.0.1:8000/api/trigger-attack-test', { method: 'POST' });
            const data = await res.json();           
            if (data.status === 'Success') {
              let timeLeft = 60;
              const timer = setInterval(() => {
                timeLeft -= 1;
                setInterceptCountdown(timeLeft);                
                if (timeLeft <= 0) {
                  clearInterval(timer);
                  setIsIntercepting(false);                 
                  // Trigger exactly ONE clean single file download without reloading the SPA
                  const downloadUrl = `http://127.0.0.1:8000/download-pcap/${data.pcap_file}`;
                  const link = document.createElement('a');
                  link.href = downloadUrl;
                  link.setAttribute('download', `${data.pcap_file}.pcapng`);
                  document.body.appendChild(link);
                  link.click();
                  link.remove();
                }
              }, 1000);
            } else {
              setIsIntercepting(false);
              alert('Failed to initiate capture: ' + data.message);
            }
          } catch (err) {
            setIsIntercepting(false);
            alert('Error connecting to backend engine.');
          }
        }}
        style={{ 
          padding: '10px 20px', 
          backgroundColor: isIntercepting ? '#6b7280' : '#e11d48', 
          color: '#fff', 
          border: 'none', 
          borderRadius: '6px', 
          cursor: isIntercepting ? 'not-allowed' : 'pointer', 
          fontWeight: '700', 
          fontSize: '0.875rem' 
        }}
      >
        {isIntercepting ? `Capturing Live Traffic... (${interceptCountdown}s)` : '1-Click Live Intercept (1 Min Capture)'}
      </button>
      {/* Manual File Upload Label */}
      <label style={{ display: 'inline-block', padding: '10px 20px', backgroundColor: '#4f46e5', color: '#fff', borderRadius: '6px', cursor: 'pointer', fontWeight: '600', fontSize: '0.875rem' }}>
        Upload .pcapng Capture File
        <input type="file" accept=".pcapng,.pcap" style={{ display: 'none' }} onChange={async (e) => {
          const file = e.target.files[0];
          if (!file) return;
          const formData = new FormData();
          formData.append('file', file);
          const res = await fetch('http://127.0.0.1:8000/api/pcap/inspect', { method: 'POST', body: formData });
          const data = await res.json();
          if (data.status === 'Success') {
            window.pcapPacketsState = data.packets;
            setCurrentView('wiresharkResults');
          }
        }} />
      </label>
    </div>
  </div>
)}
{/* Wireshark Mode Interactive Packet Inspector */}
{currentView === 'wiresharkResults' && (
  <WiresharkInspectorPane 
    packets={window.pcapPacketsState || []} 
    onUploadNew={() => setCurrentView('wireshark')} 
  />
)}
        {/* compliance mapping view */}
        {currentView === 'compliance' && (
          // White container card defining bounds of mapping matrix
          <div style={{ backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.1)', padding: '24px' }}>
            <h2 style={{ fontSize: '1.25rem', fontWeight: '700', marginBottom: '16px', color: '#111827' }}>Enterprise GRC (Governance, Risk, and Compliance) Mapping</h2>
            <p style={{ fontSize: '0.875rem', color: '#6b7280', marginBottom: '24px' }}>This matrix maps the platform's active detection engines to legally mandated cybersecurity framework controls, proving audit readiness.</p>           
            {/* Hardcoded HTML table visually mapping the framework standards */}
            <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>
              <thead style={{ backgroundColor: '#f3f4f6', borderBottom: '1px solid #e5e7eb' }}>
                <tr>
                  <th style={{ padding: '12px 16px', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase' }}>Platform Engine</th>
                  <th style={{ padding: '12px 16px', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase' }}>Framework</th>
                  <th style={{ padding: '12px 16px', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase' }}>Control ID & Mandate</th>
                  <th style={{ padding: '12px 16px', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase' }}>Audit Status</th>
                </tr>
              </thead>
              <tbody>
                {/* Embedded literal array mapping specific engine capabilities to ISO/NIST controls */}
                {[
                  { engine: "File Integrity Monitoring (FIM)", framework: "CIS Controls v8", control: "Control 3.14: Log Sensitive Data Access", status: "Compliant" },
                  { engine: "ML Network Anomaly Detection", framework: "NIST CSF", control: "DE.CM-1: The network is monitored to detect potential cybersecurity events", status: "Compliant" },
                  { engine: "Sysmon EDR Kernel Hooks", framework: "ISO/IEC 27001", control: "A.12.4.1: Event Logging (System admin activities must be logged)", status: "Compliant" },
                  { engine: "Decoy Honeypot Trap (Port 2121)", framework: "MITRE / NIST", control: "RS.AN-1: Incidents are investigated and contained (Active Defense)", status: "Compliant" },
                  { engine: "Brute Force Authentication Engine", framework: "PCI-DSS v4.0", control: "Req 8.3.4: Limit repeated access attempts (invalid login loops)", status: "Compliant" },
                ].map((row, idx) => (
                  <tr key={idx} style={{ borderBottom: '1px solid #e5e7eb' }}>
                    <td style={{ padding: '16px', fontSize: '0.875rem', fontWeight: '600', color: '#111827' }}>{row.engine}</td>
                    <td style={{ padding: '16px', fontSize: '0.875rem', color: '#4f46e5', fontWeight: '600' }}>{row.framework}</td>
                    <td style={{ padding: '16px', fontSize: '0.875rem', color: '#374151' }}>{row.control}</td>
                    <td style={{ padding: '16px' }}>
                      <span style={{ padding: '4px 10px', borderRadius: '9999px', fontSize: '0.75rem', fontWeight: '600', backgroundColor: '#d1fae5', color: '#065f46' }}>
                        {row.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {/* forensics & incident response view */}
        {currentView === 'diagnostics' && (
          // Wrapper for diagnostics interface
          <div style={{ backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.1)', padding: '24px' }}>
            {/* Input row */}
            <div style={{ display: 'flex', gap: '16px', marginBottom: '24px', alignItems: 'flex-end' }}>
              <div style={{ flex: 1 }}>
                {/* Tool Selection Label */}
                <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase', marginBottom: '6px' }}>Diagnostic Tool</label>
                {/* Select menu determining the backend command string mapped into subprocess */}
                <select value={diagCmd} onChange={(e) => setDiagCmd(e.target.value)} style={{ width: '100%', padding: '10px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '0.875rem' }}>
                  <option value="netstat">Network Connections (netstat -ano)</option>
                  <option value="ipconfig">Interface Config (ipconfig /all)</option>
                  <option value="tasklist">Running Processes (tasklist)</option>
                  <option value="systeminfo">System Specs (systeminfo)</option>
                  <option value="whoami">User Privileges (whoami /priv)</option>
                  <option value="arp">ARP Cache (arp -a)</option>
                  <option value="nslookup">DNS Lookup (nslookup)</option>
                  <option value="tracert">Trace Route (tracert)</option>
                  <option value="taskkill">Kill Process (taskkill /PID)</option>
                </select>
              </div>              
              {/* Conditionally display the target input box ONLY for commands that require an argument */}
              {(diagCmd === 'nslookup' || diagCmd === 'tracert' || diagCmd === 'taskkill') && (
                <div style={{ flex: 1 }}>
                  {/* Target Label */}
                  <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase', marginBottom: '6px' }}>Target (IP / Domain / PID)</label>
                  {/* Target Input */}
                  <input type="text" value={diagTarget} onChange={(e) => setDiagTarget(e.target.value)} placeholder="e.g. 10424 or google.com" style={{ width: '100%', padding: '10px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '0.875rem' }} />
                </div>
              )}              
              {/* Button triggering the executeDiagnostic fetch payload */}
              <button onClick={executeDiagnostic} disabled={isDiagRunning} style={{ padding: '10px 24px', backgroundColor: '#111827', color: '#ffffff', border: 'none', borderRadius: '6px', fontWeight: '600', cursor: isDiagRunning ? 'not-allowed' : 'pointer' }}>
                {/* Dynamically adjust button text state */}
                {isDiagRunning ? 'Executing...' : 'Execute Tool'}
              </button>
            </div>           
            {/* Simulated terminal block printing the raw text output from the backend subprocess result */}
            <div style={{ backgroundColor: '#111827', borderRadius: '6px', padding: '16px', overflowX: 'auto', maxHeight: '500px', overflowY: 'auto' }}>
              {/* Preformatted text block retaining line breaks */}
              <pre style={{ margin: 0, color: '#10b981', fontFamily: 'monospace', fontSize: '0.875rem', whiteSpace: 'pre-wrap' }}>{diagOutput}</pre>
            </div>
          </div>
        )}
        {/*5. HISTORICAL SEARCH & MAIN UI SHARED LOGIC */}
        {/* Only render this massive lower logic block if NOT looking at dashboard/trends/cef/compliance/diagnostics */}
        {currentView !== 'dashboard' && currentView !== 'trends' && currentView !== 'cefViewer' && currentView !== 'compliance' && currentView !== 'diagnostics' && currentView !== 'wireshark' && currentView !== 'wiresharkResults' && (
          <>
            {/* Top Container grouping all search filter parameters */}
            <div style={{ display: 'flex', gap: '16px', backgroundColor: '#ffffff', padding: '16px', borderRadius: '8px', border: '1px solid #e5e7eb', marginBottom: '24px', alignItems: 'flex-end', flexWrap: 'wrap' }}>
             
              {/* Filter Search Input: IP Address */}
              <div style={{ flex: 1, minWidth: '150px' }}>
                {/* IP Label */}
                <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase', marginBottom: '6px' }}>Filter by IP Address</label>
                {/* IP Field */}
                <input type="text" value={searchIp} onChange={(e) => setSearchIp(e.target.value)} placeholder="e.g. 47.128" style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '0.875rem' }} />
              </div>             
              {/* Filter Search Input: Date Parameter */}
              <div style={{ flex: 1, minWidth: '150px' }}>
                {/* Date Label */}
                <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase', marginBottom: '6px' }}>Filter by Date/Time</label>
                {/* Date Field */}
                <input type="text" value={searchDate} onChange={(e) => setSearchDate(e.target.value)} placeholder="e.g. 2026-07-14" style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '0.875rem' }} />
              </div>             
              {/* Filter Search Input: Event Name */}
              <div style={{ flex: 1, minWidth: '150px' }}>
                {/* Event Label */}
                <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase', marginBottom: '6px' }}>Filter by Event Name</label>
                {/* Event Field */}
                <input type="text" value={searchName} onChange={(e) => setSearchName(e.target.value)} placeholder="e.g. Failed" style={{ width: '100%', boxSizing: 'border-box', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '0.875rem' }} />
              </div>             
              {/* Filter Search Dropdown: Specific Severity Threshold */}
              <div style={{ flex: 1, minWidth: '150px' }}>
                {/* Threat Label */}
                <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', textTransform: 'uppercase', marginBottom: '6px' }}>Filter by Threat Level</label>
                {/* Threat Select dropdown */}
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
              {/* Button triggering the advanced MongoDB regex query logic via handleSearchLogs */}
              <button onClick={handleSearchLogs} style={{ padding: '8px 24px', backgroundColor: '#4f46e5', color: '#ffffff', border: 'none', borderRadius: '6px', fontWeight: '600', cursor: 'pointer', height: '38px', fontSize: '0.875rem' }}>
                Query Logs
              </button>
            </div>            
            {/* Historical or High-Threat Dedicated Output Table */}
            <div style={{ backgroundColor: '#ffffff', borderRadius: '8px', border: '1px solid #e5e7eb', boxShadow: '0 1px 3px 0 rgba(0, 0, 0, 0.1)', overflow: 'hidden', marginBottom: '40px' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left' }}>               
                {/* Swap header background and text color explicitly if rendering the fullHighThreats view */}
                <thead style={{ backgroundColor: currentView === 'fullHighThreats' ? '#fef2f2' : '#f3f4f6', borderBottom: '1px solid #e5e7eb' }}>
                  <tr>
                    <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: currentView === 'fullHighThreats' ? '#991b1b' : '#4b5563', textTransform: 'uppercase' }}>Timestamp</th>
                    <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: currentView === 'fullHighThreats' ? '#991b1b' : '#4b5563', textTransform: 'uppercase' }}>Source IP Reference</th>
                    <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: currentView === 'fullHighThreats' ? '#991b1b' : '#4b5563', textTransform: 'uppercase' }}>Authentication Details</th>
                    <th style={{ padding: '12px 24px', fontSize: '0.75rem', fontWeight: '600', color: currentView === 'fullHighThreats' ? '#991b1b' : '#4b5563', textTransform: 'uppercase' }}>Threat Status (CIS)</th>
                  </tr>
                </thead>                
                <tbody>
                  {/* Empty state: Display instructions before first query run */}
                  {searchResults.length === 0 ? (
                    <tr><td colSpan="4" style={{ padding: '24px', textAlign: 'center', color: '#9ca3af', fontSize: '0.875rem' }}>Enter filter criteria parameters above and click Query Logs to scan database documents.</td></tr>
                  ) : (
                    // Run iterative array filter before mapping the specific rows to UI elements
                    searchResults
                      .filter(log => {
                        // Enforce logic rule: If currently viewing High Threats page, aggressively strip out anything classified as Low or Guarded
                        if (currentView === 'fullHighThreats') {
                          return !log.threat_level.includes('Low') && !log.threat_level.includes('Guarded');
                        }
                        // Default filter behavior: allow all arrays through to the UI
                        return true;
                      })
                      // Map the successfully filtered query array into HTML table rows
                      .map((log, index) => (
                      <tr key={index} style={{ borderBottom: '1px solid #e5e7eb', backgroundColor: '#ffffff' }}>
                        {/* Display Timestamp explicitly */}
                        <td style={{ padding: '16px 24px', fontSize: '0.875rem', color: '#374151' }}>{log.timestamp}</td>
                        {/* Display the Source IP String */}
                        <td style={{ padding: '16px 24px', fontSize: '0.875rem', fontWeight: '500', color: '#111827' }}>{log.ip}</td>
                        {/* Interactive UI Block holding Event details, forensics, and PCAP data */}
                        <td style={{ padding: '16px 24px', fontSize: '0.875rem', color: '#4b5563' }}>
                          {/* Create a single clean flex column container for the text and buttons */}
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', alignItems: 'flex-start' }}>
                            {/* Render the core authentication event description text explicitly */}
                            <span>{log.auth_event}</span>
                            {/* Create a horizontal flex row container for the dynamic action buttons */}
                            <div style={{ display: 'flex', gap: '8px', marginTop: '4px' }}>
                              {/* Evaluator checking if embedded EDR data exists without any nested JSX comments */}
                              {log.forensics && <button onClick={() => setForensicsModal(log)} style={{ padding: '4px 12px', backgroundColor: '#111827', color: '#ffffff', border: 'none', borderRadius: '4px', fontSize: '0.75rem', cursor: 'pointer', fontWeight: '600' }}>[View] Forensics</button>}
                              {/* Evaluator checking if native pktmon PCAP metadata exists without any nested JSX comments */}
                              {log.pcap_file && <PcapDownloadButton filename={log.pcap_file} />}
                            {/* Close the horizontal flex row container */}
                            </div>
                          {/* Close the main flex column container */}
                          </div>
                        {/* Close TD element */}
                        </td>
                        {/* Final Threat Level Badge TD element */}
                        <td style={{ padding: '16px 24px' }}>
                          {/* Call the CSS mapping utility function directly inside the style prop mapping the exact colors based on the text level */}
                          <span style={{ padding: '4px 10px', borderRadius: '9999px', fontSize: '0.75rem', fontWeight: '600', backgroundColor: getBadgeStyle(log.threat_level).bg, color: getBadgeStyle(log.threat_level).color }}>
                            {log.threat_level}
                          </span>
                        </td>
                      {/* Close the iterated row block */}
                      </tr>
                    // Close the map function
                    ))
                  // Close the ternary condition
                  )}
                {/* Close table body */}
                </tbody>
              {/* Close table element */}
              </table>
            {/* Close table container div */}
            </div>
          {/* Close the React fragment encompassing the view */}
          </>
        // Close the conditional rendering view block
        )}
      {/* Close the main right-hand dashboard wrapper spanning the layout */}
      </div>
      {/* Modal Header Panel */}
{/* Deep Forensics Analysis (EDR) */}
{forensicsModal && (
  <div
    style={{
      position: 'fixed',
      inset: 0,
      backgroundColor: 'rgba(0, 0, 0, 0.75)',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'center',
      zIndex: 1000,
      padding: '20px',
    }}
  >
    <div
      style={{
        width: '95%',
        maxWidth: '1400px',
        maxHeight: '90vh',
        backgroundColor: '#111827',
        borderRadius: '10px',
        border: '1px solid #374151',
        overflow: 'hidden',
        boxShadow: '0 20px 50px rgba(0, 0, 0, 0.5)',
      }}
    >
      {/* Modal Header */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '16px 20px',
          borderBottom: '1px solid #374151',
          backgroundColor: '#1f2937',
        }}
      >
        <h2
          style={{
            margin: 0,
            color: '#ffffff',
            fontSize: '1.25rem',
            fontWeight: '700',
          }}
        >
          Deep Forensics Analysis (EDR)
        </h2>

        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
          }}
        >
          {/* Surface the PCAP Download button directly in the modal header */}
          {forensicsModal.pcap_file && (
            <button
              onClick={() =>
                window.open(
                  `http://127.0.0.1:8000/download-pcap/${forensicsModal.pcap_file}`,
                  '_blank'
                )
              }
              style={{
                padding: '6px 16px',
                backgroundColor: '#059669',
                color: '#ffffff',
                border: 'none',
                borderRadius: '4px',
                fontSize: '0.875rem',
                cursor: 'pointer',
                fontWeight: '600',
              }}
            >
              Download PCAP
            </button>
          )}

          <button
            onClick={() => setForensicsModal(null)}
            style={{
              background: 'transparent',
              border: 'none',
              color: '#9ca3af',
              fontSize: '1.25rem',
              cursor: 'pointer',
            }}
          >
            Close
          </button>
        </div>
      </div>

      {/* Modal Body */}
      <div
        style={{
          padding: '20px',
          maxHeight: 'calc(90vh - 75px)',
          overflowY: 'auto',
        }}
      >
        {/* Internal Flexbox layout */}
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: '20px',
          }}
        >
          {/* Block 1: React Flow Visual Process Execution Tree */}
          <div
            style={{
              backgroundColor: '#1f2937',
              border: '1px solid #374151',
              borderRadius: '8px',
              padding: '16px',
            }}
          >
            <h3
              style={{
                margin: '0 0 12px 0',
                color: '#ffffff',
                fontSize: '1rem',
                fontWeight: '600',
              }}
            >
              Process Execution Tree
            </h3>

            <div
              style={{
                height: '420px',
                backgroundColor: '#f9fafb',
                borderRadius: '6px',
                overflow: 'hidden',
              }}
            >
              <ReactFlow
                nodes={[
                  {
                    id: 'parent',
                    data: {
                      label: (
                        <div>
                          <div
                            style={{
                              fontWeight: '700',
                              marginBottom: '5px',
                            }}
                          >
                            Parent Process
                          </div>

                          <div
                            style={{
                              fontSize: '12px',
                              wordBreak: 'break-word',
                            }}
                          >
                            {forensicsModal.forensics.parent_image}
                          </div>

                          <div
                            style={{
                              fontSize: '11px',
                              marginTop: '4px',
                              wordBreak: 'break-word',
                              opacity: 0.8,
                            }}
                          >
                            {forensicsModal.forensics.parent_cmd}
                          </div>
                        </div>
                      ),
                    },
                    position: {
                      x: 250,
                      y: 0,
                    },
                    style: {
                      background: '#e0f2fe',
                      color: '#111827',
                      border: '1px solid #075985',
                      width: 300,
                      borderRadius: '6px',
                    },
                  },

                  {
                    id: 'child',
                    data: {
                      label: (
                        <div>
                          <div
                            style={{
                              fontWeight: '700',
                              marginBottom: '5px',
                            }}
                          >
                            Malicious Process
                          </div>

                          <div
                            style={{
                              fontSize: '12px',
                              wordBreak: 'break-word',
                            }}
                          >
                            {forensicsModal.forensics.image}
                          </div>

                          <div
                            style={{
                              fontSize: '11px',
                              marginTop: '4px',
                              wordBreak: 'break-word',
                              opacity: 0.8,
                            }}
                          >
                            {forensicsModal.forensics.cmd}
                          </div>
                        </div>
                      ),
                    },
                    position: {
                      x: 250,
                      y: 120,
                    },
                    style: {
                      background: '#fee2e2',
                      color: '#991b1b',
                      border: '1px solid #991b1b',
                      width: 300,
                      borderRadius: '6px',
                    },
                  },

                  ...(forensicsModal.forensics.dlls || []).map(
                    (dll, i) => ({
                      id: `dll-${i}`,
                      data: {
                        label: (
                          <div>
                            <div
                              style={{
                                fontWeight: '700',
                                marginBottom: '4px',
                              }}
                            >
                              Injected DLL
                            </div>

                            <div
                              style={{
                                fontSize: '10px',
                                wordBreak: 'break-word',
                              }}
                            >
                              {dll}
                            </div>
                          </div>
                        ),
                      },
                      position: {
                        x: 50 + i * 160,
                        y: 250,
                      },
                      style: {
                        background: '#f3e8ff',
                        color: '#7e22ce',
                        border: '1px solid #7e22ce',
                        width: 140,
                        fontSize: '10px',
                        borderRadius: '6px',
                      },
                    })
                  ),
                ]}
                edges={[
                  {
                    id: 'e-parent-child',
                    source: 'parent',
                    target: 'child',
                    animated: true,
                    style: {
                      stroke: '#991b1b',
                      strokeWidth: 2,
                    },
                    markerEnd: {
                      type: MarkerType.ArrowClosed,
                      color: '#991b1b',
                    },
                  },

                  ...(forensicsModal.forensics.dlls || []).map(
                    (dll, i) => ({
                      id: `e-child-dll-${i}`,
                      source: 'child',
                      target: `dll-${i}`,
                      animated: true,
                      style: {
                        stroke: '#7e22ce',
                        strokeDasharray: '5 5',
                      },
                      markerEnd: {
                        type: MarkerType.ArrowClosed,
                        color: '#7e22ce',
                      },
                    })
                  ),
                ]}
                fitView
              />
            </div>
          </div>

          {/* Block 2: Network Connections & Loaded Modules */}
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: '1fr 1fr',
              gap: '20px',
            }}
          >
            {/* Network Connections */}
            <div
              style={{
                backgroundColor: '#1f2937',
                border: '1px solid #374151',
                borderRadius: '8px',
                padding: '16px',
              }}
            >
              <h3
                style={{
                  margin: '0 0 12px 0',
                  color: '#ffffff',
                  fontSize: '1rem',
                  fontWeight: '600',
                }}
              >
                Network Connections
              </h3>

              {(!forensicsModal.forensics.network ||
                forensicsModal.forensics.network.length === 0) ? (
                <div
                  style={{
                    color: '#9ca3af',
                    padding: '20px 0',
                    textAlign: 'center',
                  }}
                >
                  No network activity detected
                </div>
              ) : (
                <div
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '8px',
                  }}
                >
                  {forensicsModal.forensics.network.map((net, i) => (
                    <div
                      key={i}
                      style={{
                        backgroundColor: '#111827',
                        border: '1px solid #374151',
                        borderRadius: '5px',
                        padding: '10px',
                        color: '#d1d5db',
                        fontSize: '0.875rem',
                        wordBreak: 'break-word',
                      }}
                    >
                      {typeof net === 'object'
                        ? JSON.stringify(net)
                        : net}
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Modules / DLLs Loaded */}
            <div
              style={{
                backgroundColor: '#1f2937',
                border: '1px solid #374151',
                borderRadius: '8px',
                padding: '16px',
              }}
            >
              <h3
                style={{
                  margin: '0 0 12px 0',
                  color: '#ffffff',
                  fontSize: '1rem',
                  fontWeight: '600',
                }}
              >
                Modules / DLLs Loaded
              </h3>

              {(!forensicsModal.forensics.dlls ||
                forensicsModal.forensics.dlls.length === 0) ? (
                <div
                  style={{
                    color: '#9ca3af',
                    padding: '20px 0',
                    textAlign: 'center',
                  }}
                >
                  No malicious DLLs identified
                </div>
              ) : (
                <div
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '8px',
                  }}
                >
                  {forensicsModal.forensics.dlls.map((dll, i) => (
                    <div
                      key={i}
                      style={{
                        backgroundColor: '#111827',
                        border: '1px solid #7e22ce',
                        borderRadius: '5px',
                        padding: '10px',
                        color: '#d8b4fe',
                        fontSize: '0.875rem',
                        wordBreak: 'break-word',
                      }}
                    >
                      {dll}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
)}
    </div>
  );
}