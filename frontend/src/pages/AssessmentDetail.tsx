import React from 'react'
import { useParams } from 'react-router-dom'
import { ArrowLeft } from 'lucide-react'

const AssessmentDetail: React.FC = () => {
  const { id } = useParams<{ id: string }>()

  return (
    <div className="max-w-5xl mx-auto">
      {/* Back Button */}
      <a href="/assessments" className="text-blue-600 hover:text-blue-800 flex items-center gap-2 mb-4">
        <ArrowLeft className="h-4 w-4" />
        Back to Assessments
      </a>

      {/* Header */}
      <div className="bg-white rounded-lg shadow p-6 mb-6">
        <div className="flex items-start justify-between">
          <div>
            <h1 className="text-2xl font-bold text-gray-900">Assessment #{id}</h1>
            <p className="text-gray-500 mt-1">Target: https://example.com</p>
          </div>
          <span className="px-3 py-1 bg-green-100 text-green-800 rounded-full text-sm font-medium">
            Completed
          </span>
        </div>
        <div className="mt-6 grid grid-cols-4 gap-6">
          <div>
            <p className="text-sm text-gray-500">Security Score</p>
            <p className="text-2xl font-bold text-yellow-600">85/100</p>
          </div>
          <div>
            <p className="text-sm text-gray-500">Critical</p>
            <p className="text-2xl font-bold text-red-600">2</p>
          </div>
          <div>
            <p className="text-sm text-gray-500">High</p>
            <p className="text-2xl font-bold text-orange-600">5</p>
          </div>
          <div>
            <p className="text-sm text-gray-500">Total Findings</p>
            <p className="text-2xl font-bold text-gray-900">23</p>
          </div>
        </div>
      </div>

      {/* Findings Sections */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Critical Findings */}
        <div className="bg-white rounded-lg shadow">
          <div className="px-6 py-4 border-b border-red-100 bg-red-50">
            <h3 className="font-semibold text-red-900">Critical Findings</h3>
          </div>
          <div className="divide-y divide-gray-100">
            <div className="px-6 py-4">
              <p className="font-medium text-gray-900">SQL Injection in User Search</p>
              <p className="text-sm text-gray-500 mt-1">Backend Team</p>
              <div className="mt-2 flex items-center gap-2">
                <span className="text-xs bg-red-100 text-red-800 px-2 py-0.5 rounded">95% confidence</span>
                <span className="text-xs bg-gray-100 text-gray-800 px-2 py-0.5 rounded">CWE-89</span>
              </div>
            </div>
            <div className="px-6 py-4">
              <p className="font-medium text-gray-900">Exposed Database Port</p>
              <p className="text-sm text-gray-500 mt-1">Cloud Team</p>
              <div className="mt-2 flex items-center gap-2">
                <span className="text-xs bg-red-100 text-red-800 px-2 py-0.5 rounded">90% confidence</span>
                <span className="text-xs bg-gray-100 text-gray-800 px-2 py-0.5 rounded">CWE-284</span>
              </div>
            </div>
          </div>
        </div>

        {/* Findings by Team */}
        <div className="bg-white rounded-lg shadow">
          <div className="px-6 py-4 border-b border-gray-200">
            <h3 className="font-semibold text-gray-900">Findings by Team</h3>
          </div>
          <div className="p-6 space-y-4">
            <div className="flex items-center justify-between">
              <span className="text-gray-600">Frontend Team</span>
              <span className="font-medium">5 findings</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-gray-600">Backend Team</span>
              <span className="font-medium">8 findings</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-gray-600">API Team</span>
              <span className="font-medium">3 findings</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-gray-600">Database Team</span>
              <span className="font-medium">2 findings</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-gray-600">Cloud Team</span>
              <span className="font-medium">3 findings</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}

export default AssessmentDetail
