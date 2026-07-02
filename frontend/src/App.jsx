// Import the core React library to build our user interface components
import React from 'react';
// Define our main functional component named 'App'
function App() {
  // The 'return' statement outputs the JSX (HTML inside JavaScript) to the browser
  return (
    // A 'div' is a container. We use inline styling to center our text on the screen
    <div style={{ textAlign: 'center', marginTop: '50px', fontFamily: 'sans-serif' }}>
      {/* In JSX, comments inside the HTML part must be wrapped in braces and block syntax */}
      <h1>DevSecOps Threat Intelligence Platform</h1>     
      {/* This ensures the browser does not read your developer notes as text */}
      <p>Frontend React UI is successfully running and ready for development.</p>
    </div>
  );
}
// Export the 'App' component so it can be rendered by the main entry file (main.jsx)
export default App;