import React from 'react';
// Import the new LogDashboard instead of the deleted scanner UI
import LogDashboard from './LogDashboard';
function App() {
  return (
    // Remove default margins and padding to allow full-screen dark mode
    <div style={{ margin: 0, padding: 0 }}>
      <LogDashboard />
    </div>
  );
}
export default App;