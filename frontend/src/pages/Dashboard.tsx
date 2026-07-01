import React from 'react'

const Dashboard: React.FC = () => {
  // Mock data - will come from API
  const stats = {
    overallScore: 78,
    totalAssessments: 12,
    criticalFindings: 3,
    highFindings: 7,
    riskTrend: 'improving',
    recent: [
      { id: '1', name: 'Assessment of example.com', status: 'completed', score: 85, date: '2024-01-15' },
      { id: '2', name: 'Assessment of test.com', status: 'scanning', score: null, date: '2024-01-14' },
    ],
  }

  return (
    <div className="space-y-6">
      {/* Stats Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-6">
        {/* Security Score */}
        <div className="bg-white rounded-lg shadow p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm font-medium text-gray-500">Security Score</p>
              <h3 className={`text-3xl font-bold ${
                stats.overallScore >= 80 ? 'text-green-600' :
                stats.overallScore >= 60 ? 'text-yellow-600' :
                'text-red-600'
              }`}>
                {stats.overallScore}
              </h3>
            </div>
            <div className={`h-12 w-12 rounded-full flex items-center justify-center ${
              stats.overallScore >= 80 ? 'bg-green-100' :
              stats.overallScore >= 60 ? 'bg-yellow-100' :
              'bg-red-100'
            }`}>
              <span className="text-lg">🛡️</span>
            </div>
          </div>
          <p className="mt-2 text-sm text-gray-500">
            Risk is {stats.riskTrend}
          </p>
        </div>

        {/* Total Assessments */}
        <div className="bg-white rounded-lg shadow p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm font-medium text-gray-500">Assessments</p>
              <h3 className="text-3xl font-bold text-gray-900">{stats.totalAssessments}</h3>
            </div>
            <div className="h-12 w-12 rounded-full bg-blue-100 flex items-center justify-center">
              <span className="text-lg">📊</span>
            </div>
          </div>
          <p className="mt-2 text-sm text-gray-500">All time</p>
        </div>

        {/* Critical Findings */}
        <div className="bg-white rounded-lg shadow p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm font-medium text-gray-500">Critical</p>
              <h3 className="text-3xl font-bold text-red-600">{stats.criticalFindings}</h3>
            </div>
            <div className="h-12 w-12 rounded-full bg-red-100 flex items-center justify-center">
              <span className="text-lg">🔴</span>
            </div>
          </div>
          <p className="mt-2 text-sm text-gray-500">Require immediate action</p>
        </div>

        {/* High Findings */}
        <div className="bg-white rounded-lg shadow p-6">
          <div className="flex items-center justify-between">
            <div>
              <p className="text-sm font-medium text-gray-500">High</p>
              <h3 className="text-3xl font-bold text-orange-600">{stats.highFindings}</h3>
            </div>
            <div className="h-12 w-12 rounded-full bg-orange-100 flex items-center justify-center">
              <span className="text-lg">🟠</span>
            </div>
          </div>
          <p className="mt-2 text-sm text-gray-500">Priority fixes needed</p>
        </div>
      </div>

      {/* Recent Assessments */}
      <div className="bg-white rounded-lg shadow">
        <div className="px-6 py-4 border-b border-gray-200">
          <h3 className="text-lg font-semibold text-gray-900">Recent Assessments</h3>
        </div>
        <div className="divide-y divide-gray-200">
          {stats.recent.map((assessment) => (
            <div key={assessment.id} className="px-6 py-4 flex items-center justify-between">
              <div>
                <p className="font-medium text-gray-900">{assessment.name}</p>
                <p className="text-sm text-gray-500">{assessment.date}</p>
              </div>
              <div className="flex items-center gap-4">
                <span className={`px-3 py-1 rounded-full text-xs font-medium ${
                  assessment.status === 'completed' 
                    ? 'bg-green-100 text-green-800'
                    : 'bg-blue-100 text-blue-800'
                }`}>
                  {assessment.status}
                </span>
                {assessment.score && (
                  <span className={`font-bold ${
                    assessment.score >= 80 ? 'text-green-600' :
                    assessment.score >= 60 ? 'text-yellow-600' :
                    'text-red-600'
                  }`}>
                    {assessment.score}/100
                  </span>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

export default Dashboard
