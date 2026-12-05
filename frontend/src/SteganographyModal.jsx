import React, { useState } from 'react';

const SteganographyModal = ({ isOpen, onClose }) => {
  const [mode, setMode] = useState('maker'); 
  const [technique, setTechnique] = useState('lsb'); // New state for encoding type
  const [file, setFile] = useState(null);
  const [payload, setPayload] = useState('');
  const [result, setResult] = useState(null); // Now holds the full JSON report object
  const [isProcessing, setIsProcessing] = useState(false);

  if (!isOpen) return null;

  const handleProcess = async () => {
    if (!file) {
      setResult({ type: 'error', message: "Error: Please upload a target file first." });
      return;
    }
    
    if (mode === 'maker' && !payload) {
      setResult({ type: 'error', message: "Error: Please enter a secret payload to hide." });
      return;
    }

    setIsProcessing(true);
    setResult(null);

    const formData = new FormData();
    formData.append('file', file);
    formData.append('mode', mode);
    if (mode === 'maker') {
      formData.append('payload', payload);
      formData.append('technique', technique);
    }

    try {
      const response = await fetch('http://127.0.0.1:8000/api/steganography', { 
        method: 'POST',   
        body: formData    
      });

      if (mode === 'maker') {
        if (!response.ok) {
            const errData = await response.json();
            setResult({ type: 'error', message: `Error: ${errData.message}` });
        } else {
            const blob = await response.blob();
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `stego_${technique}_${file.name}`;
            document.body.appendChild(a);
            a.click();
            a.remove();
            window.URL.revokeObjectURL(url);
            setResult({ type: 'success', message: `Success: Payload securely embedded using ${technique.toUpperCase()}. File downloaded.` });
        }
      } else {
        const data = await response.json();
        setResult({ type: 'report', data: data });
      }
    } catch(error) {
      setResult({ type: 'error', message: "Error: Server connection failed. Ensure backend is running on port 8000." });
    } finally {
      setIsProcessing(false);
    }
  };

  const overlayStyle = {
    position: 'fixed', top: 0, left: 0, right: 0, bottom: 0,
    backgroundColor: 'rgba(17, 24, 39, 0.8)',
    zIndex: 9999, display: 'flex', justifyContent: 'center', alignItems: 'center'
  };

  const modalStyle = {
    backgroundColor: '#ffffff', color: '#111827', width: '550px',
    borderRadius: '8px', boxShadow: '0 20px 25px -5px rgba(0, 0, 0, 0.5)', overflow: 'hidden',
    border: '1px solid #374151'
  };

  const headerStyle = {
    padding: '16px 24px', backgroundColor: '#f9fafb', borderBottom: '1px solid #e5e7eb',
    display: 'flex', justifyContent: 'space-between', alignItems: 'center'
  };

  const bodyStyle = { 
    padding: '24px', display: 'flex', flexDirection: 'column', gap: '20px' 
  };

  const activeBtnStyle = {
    flex: 1, padding: '10px', backgroundColor: '#4f46e5', color: '#fff', border: 'none',
    borderRadius: '6px', fontWeight: '600', cursor: 'pointer', fontSize: '0.875rem'
  };

  const inactiveBtnStyle = {
    flex: 1, padding: '10px', backgroundColor: '#f3f4f6', color: '#4b5563', border: '1px solid #d1d5db',
    borderRadius: '6px', fontWeight: '500', cursor: 'pointer', fontSize: '0.875rem'
  };

  const inputStyle = {
    width: '100%', boxSizing: 'border-box', padding: '10px 12px',
    border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '0.875rem',
    backgroundColor: '#f9fafb', color: '#111827'
  };

  return (
    <div style={overlayStyle}>
      <div style={modalStyle}>
        <div style={headerStyle}>
          <h2 style={{ margin: 0, fontSize: '1.125rem', fontWeight: '700', color: '#111827' }}>
            DFIR Steganography {mode === 'maker' ? 'Encoder' : 'Scanner'}
          </h2>
          <button onClick={onClose} style={{ background: 'transparent', border: 'none', fontSize: '1.25rem', cursor: 'pointer', color: '#9ca3af' }}>✖</button>
        </div>
        
        <div style={bodyStyle}>
          <div style={{ display: 'flex', gap: '8px' }}>
            <button style={mode === 'maker' ? activeBtnStyle : inactiveBtnStyle} onClick={() => { setMode('maker'); setResult(null); }}>
              Payload Encoder
            </button>
            <button style={mode === 'detector' ? activeBtnStyle : inactiveBtnStyle} onClick={() => { setMode('detector'); setResult(null); }}>
              Multi-Vector Scanner
            </button>
          </div>

          <div>
            <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', marginBottom: '8px', textTransform: 'uppercase' }}>
              Target File (.png)
            </label>
            <input type="file" accept=".png" style={inputStyle} onChange={(e) => { setFile(e.target.files[0]); setResult(null); }} />
          </div>

          {mode === 'maker' && (
            <>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', marginBottom: '8px', textTransform: 'uppercase' }}>
                  Encoding Algorithm
                </label>
                <select style={inputStyle} value={technique} onChange={(e) => setTechnique(e.target.value)}>
                  <option value="lsb">Spatial LSB (Least Significant Bit)</option>
                  <option value="eof">EOF Injection (Appended Data)</option>
                  <option value="metadata">Metadata (PNG Chunk Injection)</option>
                </select>
              </div>
              <div>
                <label style={{ display: 'block', fontSize: '0.75rem', fontWeight: '600', color: '#4b5563', marginBottom: '8px', textTransform: 'uppercase' }}>
                  Secret Payload
                </label>
                <textarea 
                  placeholder="Enter the payload to embed..."
                  value={payload}
                  onChange={(e) => setPayload(e.target.value)}
                  style={{ ...inputStyle, minHeight: '80px', resize: 'vertical' }}
                />
              </div>
            </>
          )}

          {/* Render Errors or Success Messages */}
          {result && (result.type === 'error' || result.type === 'success') && (
            <div style={{ 
              padding: '12px', 
              backgroundColor: result.type === 'error' ? '#fee2e2' : '#d1fae5', 
              color: result.type === 'error' ? '#991b1b' : '#065f46', 
              border: result.type === 'error' ? '1px solid #f87171' : '1px solid #34d399',
              borderRadius: '6px', fontSize: '0.875rem', fontWeight: '500',
              wordBreak: 'break-word' 
            }}>
              {result.message}
            </div>
          )}

          {/* Render Advanced DFIR Report */}
          {result && result.type === 'report' && (
            <div style={{ padding: '16px', backgroundColor: '#f3f4f6', border: '1px solid #d1d5db', borderRadius: '6px' }}>
              <div style={{ marginBottom: '12px', display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontSize: '0.875rem', fontWeight: '700', color: '#111827' }}>{result.data.message}</span>
                <span style={{ 
                  padding: '4px 8px', borderRadius: '4px', fontSize: '0.75rem', fontWeight: '700',
                  backgroundColor: result.data.verdict === 'Clean' ? '#d1fae5' : '#fee2e2',
                  color: result.data.verdict === 'Clean' ? '#065f46' : '#991b1b'
                }}>
                  {result.data.verdict}
                </span>
              </div>
              
              {result.data.detections.length > 0 && (
                <ul style={{ listStyle: 'none', padding: 0, margin: 0, display: 'flex', flexDirection: 'column', gap: '8px' }}>
                  {result.data.detections.map((det, idx) => (
                    <li key={idx} style={{ padding: '12px', backgroundColor: '#ffffff', border: '1px solid #e5e7eb', borderRadius: '4px', fontSize: '0.75rem' }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '6px' }}>
                        <strong style={{ color: '#4f46e5' }}>{det.technique}</strong>
                        <span style={{ color: '#6b7280', fontWeight: '600' }}>Confidence: {det.confidence}</span>
                      </div>
                      <div style={{ color: '#374151', wordBreak: 'break-word' }}>
                        <strong>Extracted:</strong> {det.extracted}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          <button 
            onClick={handleProcess}
            disabled={isProcessing}
            style={{ 
              width: '100%', padding: '12px', 
              backgroundColor: isProcessing ? '#9ca3af' : '#111827', 
              color: '#fff', border: 'none', borderRadius: '6px', 
              fontWeight: '600', cursor: isProcessing ? 'not-allowed' : 'pointer',
              fontSize: '0.875rem'
            }}
          >
            {isProcessing ? 'Processing Algorithms...' : (mode === 'maker' ? 'Generate Stego-File' : 'Run Forensics Scan')}
          </button>
        </div>
      </div>
    </div>
  );
};

export default SteganographyModal;