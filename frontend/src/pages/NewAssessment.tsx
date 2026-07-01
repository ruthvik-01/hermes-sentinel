import React, { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { ArrowLeft, Globe, Check, AlertCircle } from 'lucide-react'

const NewAssessment: React.FC = () => {
  const navigate = useNavigate()
  const [step, setStep] = useState(1)
  const [formData, setFormData] = useState({
    target: '',
    name: '',
    assessment_types: ['web_security'],
  })

  const assessmentTypes = [
    { id: 'asset_discovery', label: 'Asset Discovery', description: 'DNS, subdomains, ports, technologies' },
    { id: 'web_security', label: 'Web Security', description: 'Headers, XSS, injection tests' },
    { id: 'api_security', label: 'API Security', description: 'Auth, rate limiting, IDOR' },
    { id: 'cloud_security', label: 'Cloud Security', description: 'IAM, security groups, S3' },
    { id: 'devops_review', label: 'DevOps Review', description: 'Docker, CI/CD, secrets' },
  ]

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    // In real implementation, this would call the API
    console.log('Creating assessment:', formData)
    navigate('/assessments/2/live') // Mock redirect to live scan
  }

  const toggleAssessmentType = (typeId: string) => {
    setFormData(prev => ({
      ...prev,
      assessment_types: prev.assessment_types.includes(typeId)
        ? prev.assessment_types.filter(t => t !== typeId)
        : [...prev.assessment_types, typeId]
    }))
  }

  return (
    <div className="max-w-3xl mx-auto">
      {/* Header */}
      <div className="mb-8">
        <Link to="/assessments" className="text-blue-600 hover:text-blue-800 flex items-center gap-2 mb-4">
          <ArrowLeft className="h-4 w-4" />
          Back to Assessments
        </Link>
        <h1 className="text-2xl font-bold text-gray-900">New Security Assessment</h1>
        <p className="text-gray-500">Configure your assessment target and select the security tests to run.</p>
      </div>

      {/* Progress */}
      <div className="mb-8">
        <div className="flex items-center gap-4">
          <div className={`flex items-center gap-2 ${step >= 1 ? 'text-blue-600' : 'text-gray-400'}`}>
            <div className={`h-8 w-8 rounded-full flex items-center justify-center font-bold ${
              step >= 1 ? 'bg-blue-600 text-white' : 'bg-gray-200'
            }`}>1</div>
            <span className="font-medium">Target</span>
          </div>
          <div className="flex-1 h-1 bg-gray-200">
            <div className={`h-full bg-blue-600 transition-all ${step >= 2 ? 'w-full' : 'w-0'}`} />
          </div>
          <div className={`flex items-center gap-2 ${step >= 2 ? 'text-blue-600' : 'text-gray-400'}`}>
            <div className={`h-8 w-8 rounded-full flex items-center justify-center font-bold ${
              step >= 2 ? 'bg-blue-600 text-white' : 'bg-gray-200'
            }`}>2</div>
            <span className="font-medium">Configure</span>
          </div>
        </div>
      </div>

      {/* Form */}
      <form onSubmit={handleSubmit} className="bg-white rounded-lg shadow p-6 space-y-6">
        {step === 1 && (
          <div className="space-y-6">
            <div>
              <label className="block text-sm font-medium text-gray-700 mb-2">
                Target URL
              </label>
              <div className="relative">
                <Globe className="absolute left-3 top-1/2 -translate-y-1/2 h-5 w-5 text-gray-400" />
                <input
                  type="url"
                  required
                  value={formData.target}
                  onChange={(e) => setFormData({ ...formData, target: e.target.value })}
                  placeholder="https://example.com"
                  className="w-full pl-10 pr-4 py-3 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-blue-500"
                />
              </div>
              <p className="mt-2 text-sm text-gray-500">
                This is the URL Hermes will assess. Must start with http:// or https://
              </p>
            </div>

            <div>
              <label className="block text-sm font-medium text-gray-700 mb-2">
                Assessment Name (Optional)
              </label>
              <input
                type="text"
                value={formData.name}
                onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                placeholder="E.g., Production API Security Review"
                className="w-full px-4 py-3 border border-gray-300 rounded-lg focus:ring-2 focus:ring-blue-500 focus:border-blue-500"
              />
            </div>

            <div className="flex justify-end">
              <button
                type="button"
                onClick={() => setStep(2)}
                disabled={!formData.target}
                className="px-6 py-3 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed"
              >
                Continue
              </button>
            </div>
          </div>
        )}

        {step === 2 && (
          <div className="space-y-6">
            <div>
              <label className="block text-sm font-medium text-gray-700 mb-4">
                Select Assessment Teams
              </label>
              <div className="space-y-3">
                {assessmentTypes.map((type) => (
                  <div
                    key={type.id}
                    onClick={() => toggleAssessmentType(type.id)}
                    className={`p-4 border-2 rounded-lg cursor-pointer transition-colors ${
                      formData.assessment_types.includes(type.id)
                        ? 'border-blue-600 bg-blue-50'
                        : 'border-gray-200 hover:border-gray-300'
                    }`}
                  >
                    <div className="flex items-start gap-4">
                      <div className={`h-6 w-6 rounded border-2 flex items-center justify-center ${
                        formData.assessment_types.includes(type.id)
                          ? 'border-blue-600 bg-blue-600'
                          : 'border-gray-300'
                      }`}>
                        {formData.assessment_types.includes(type.id) && (
                          <Check className="h-4 w-4 text-white" />
                        )}
                      </div>
                      <div className="flex-1">
                        <h4 className="font-medium text-gray-900">{type.label}</h4>
                        <p className="text-sm text-gray-500">{type.description}</p>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="bg-yellow-50 border border-yellow-200 rounded-lg p-4 flex items-start gap-3">
              <AlertCircle className="h-5 w-5 text-yellow-600 flex-shrink-0 mt-0.5" />
              <div>
                <p className="text-sm text-yellow-800">
                  <strong>Important:</strong> Only assess systems you own or have explicit permission to test.
                </p>
              </div>
            </div>

            <div className="flex justify-between">
              <button
                type="button"
                onClick={() => setStep(1)}
                className="px-6 py-3 border border-gray-300 text-gray-700 rounded-lg hover:bg-gray-50"
              >
                Back
              </button>
              <button
                type="submit"
                disabled={formData.assessment_types.length === 0}
                className="px-6 py-3 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50"
              >
                Start Assessment
              </button>
            </div>
          </div>
        )}
      </form>
    </div>
  )
}

export default NewAssessment
