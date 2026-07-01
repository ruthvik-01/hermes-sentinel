import React from 'react'
import { useParams } from 'react-router-dom'

const LiveScan: React.FC = () => {
  const { id } = useParams<{ id: string }>()

  const teams = [
    { name: 'Discovery', status: 'completed', progress: 100, checks: '10/10' },
    { name: 'Frontend', status: 'running', progress: 65, checks: '13/20' },
    { name: 'Backend', status: 'waiting', progress: 0, checks: '0/15' },
    { name: 'API', status: 'waiting', progress: 0, checks: '0/12' },
    { name: 'Database', status: 'waiting', progress: 0, checks: '0/8' },
    { name: 'Cloud', status: 'waiting', progress: 0, checks: '0/10' },
    { name: 'DevOps', status: 'waiting', progress: 0, checks: '0/6' },
    { name: 'Risk', status: 'waiting', progress: 0, checks: '0/5' },
  ]

  const currentFinding = {
    team: 'Frontend',
    tool: 'header-analyzer',
    message: 'Missing Content-Security-Policy header',
  }

  return (
    <div className="max-w-4xl mx-auto">
      <h1 className="text-2xl font-bold text-gray-900 mb-6">Live Scan: Assessment {id}</h1>

      {/* Overall Progress */}
      <div className="bg-white rounded-lg shadow p-6 mb-6">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-lg font-semibold">Overall Progress</h2>
          <span className="text-2xl font-bold text-blue-600">23%</span>
        </div>
        <div className="h-2 bg-gray-200 rounded-full overflow-hidden">
          <div className="h-full bg-blue-600 rounded-full w-[23%]" />
        </div>
        <div className="mt-4 flex items-center justify-between text-sm text-gray-500">
          <span>Current Tool: <span className="font-medium text-gray-900">{currentFinding.tool}</span></span>
          <span>Estimated time remaining: 12 minutes</span>
        </div>
      </div>

      {/* Teams Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {teams.map((team) => (
          <div key={team.name} className="bg-white rounded-lg shadow p-4">
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <div className={`h-3 w-3 rounded-full ${
                  team.status === 'completed' ? 'bg-green-500' :
                  team.status === 'running' ? 'bg-blue-500 animate-pulse' :
                  'bg-gray-300'
                }`} />
                <h3 className="font-semibold text-gray-900">{team.name} Team</h3>
              </div>
              <span className={`text-xs font-medium px-2 py-1 rounded ${
                team.status === 'completed' ? 'bg-green-100 text-green-800' :
                team.status === 'running' ? 'bg-blue-100 text-blue-800' :
                'bg-gray-100 text-gray-800'
              }`}>
                {team.status}
              </span>
            </div>
            <div className="h-2 bg-gray-200 rounded-full overflow-hidden mb-2">
              <div 
                className="h-full bg-blue-600 rounded-full transition-all duration-500"
                style={{ width: `${team.progress}%` }}
              />
            </div>
            <div className="flex items-center justify-between text-sm text-gray-500">
              <span>Checks: {team.checks}</span>
              <span>{team.progress}%</span>
            </div>
          </div>
        ))}
      </div>

      {/* Current Activity */}
      <div className="bg-blue-50 border border-blue-200 rounded-lg p-4 mt-6">
        <h3 className="font-semibold text-blue-900 mb-2">Current Activity</h3>
        <p className="text-blue-800">
          <span className="font-medium">{currentFinding.team} Team</span> running{' '}
          <span className="font-medium">{currentFinding.tool}</span>: {currentFinding.message}
        </p>
      </div>
    </div>
  )
}

export default LiveScan
