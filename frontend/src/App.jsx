import { Navigate, Route, Routes } from 'react-router-dom';
import Layout from './components/Layout';
import ActionPlan from './pages/ActionPlan';
import Coverage from './pages/Coverage';
import Login from './pages/Login';
import SlaAnalytics from './pages/SlaAnalytics';

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Login />} />

      <Route element={<Layout />}>
        <Route path="/action_plan" element={<ActionPlan />} />
        <Route path="/coverage" element={<Coverage />} />
        <Route path="/sla_analytics" element={<SlaAnalytics />} />
        {/* ancienne route de nginx, jamais servie (vulnerabilites.html n'a jamais existé) */}
        <Route path="/vulnerabilites" element={<Navigate to="/action_plan" replace />} />
      </Route>

      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
