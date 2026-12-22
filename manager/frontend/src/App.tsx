import { Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import { ProtectedRoute } from './components/ProtectedRoute';
import { AccessControlPage } from './pages/AccessControlPage';
import { AgentDetailPage } from './pages/AgentDetailPage';
import { AgentsPage } from './pages/AgentsPage';
import { AlertsPage } from './pages/AlertsPage';
import { AssistantPage } from './pages/AssistantPage';
import { AuditPage } from './pages/AuditPage';
import { CompliancePage } from './pages/CompliancePage';
import { DashboardPage } from './pages/DashboardPage';
import { EventsPage } from './pages/EventsPage';
import { LoginPage } from './pages/LoginPage';
import { MitrePage } from './pages/MitrePage';
import { PlaybooksPage } from './pages/PlaybooksPage';
import { ResponsePage } from './pages/ResponsePage';
import { RulesPage } from './pages/RulesPage';
import { ThreatIntelPage } from './pages/ThreatIntelPage';
import { YaraPage } from './pages/YaraPage';

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        element={
          <ProtectedRoute>
            <Layout />
          </ProtectedRoute>
        }
      >
        <Route index element={<DashboardPage />} />
        <Route path="agents" element={<AgentsPage />} />
        <Route path="agents/:hostId" element={<AgentDetailPage />} />
        <Route path="events" element={<EventsPage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="rules" element={<RulesPage />} />
        <Route path="response" element={<ResponsePage />} />
        <Route path="playbooks" element={<PlaybooksPage />} />
        <Route path="threat-intel" element={<ThreatIntelPage />} />
        <Route path="yara" element={<YaraPage />} />
        <Route path="compliance" element={<CompliancePage />} />
        <Route path="mitre" element={<MitrePage />} />
        <Route path="access" element={<AccessControlPage />} />
        <Route path="audit" element={<AuditPage />} />
        <Route path="assistant" element={<AssistantPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
