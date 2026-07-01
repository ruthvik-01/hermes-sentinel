import type React from 'react'
import { Routes, Route } from 'react-router-dom'
import { Layout } from './components/common/Layout'
import Dashboard from './pages/Dashboard'
import Assessments from './pages/Assessments'
import AssessmentDetail from './pages/AssessmentDetail'
import NewAssessment from './pages/NewAssessment'
import LiveScan from './pages/LiveScan'
import Reports from './pages/Reports'
import Findings from './pages/Findings'
import AskHermes from './pages/AskHermes'

function App(): JSX.Element {
  return (
    <Layout>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/assessments" element={<Assessments />} />
        <Route path="/assessments/new" element={<NewAssessment />} />
        <Route path="/assessments/:id" element={<AssessmentDetail />} />
        <Route path="/assessments/:id/live" element={<LiveScan />} />
        <Route path="/findings" element={<Findings />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/ask-hermes" element={<AskHermes />} />
      </Routes>
    </Layout>
  )
}

export default App
