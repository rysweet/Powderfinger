// Resource group-scoped workload module for the shift-left server.
//
// Provisions:
//   * Storage account (required by Function App runtime)
//   * Log Analytics workspace + workspace-based Application Insights
//   * Linux Consumption (Y1) plan and Function App running a container
//   * System-assigned managed identity
// =============================================================================

@description('Region for all resources.')
param location string

@description('Function App name.')
param funcName string

@description('App Service plan name.')
param planName string

@description('Storage account name (3-24 lowercase alphanumeric).')
param saName string

@description('Application Insights name.')
param aiName string

@description('Log Analytics workspace name.')
param lawName string

@description('Container image hosting `powderfinger serve`.')
param containerImage string

@description('Subscription ID surfaced to the running container.')
param subscriptionId string

resource law 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: lawName
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    retentionInDays: 30
  }
}

resource ai 'Microsoft.Insights/components@2020-02-02' = {
  name: aiName
  location: location
  kind: 'web'
  properties: {
    Application_Type: 'web'
    WorkspaceResourceId: law.id
  }
}

resource sa 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: saName
  location: location
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    supportsHttpsTrafficOnly: true
  }
}

resource plan 'Microsoft.Web/serverfarms@2023-12-01' = {
  name: planName
  location: location
  sku: {
    name: 'Y1'
    tier: 'Dynamic'
  }
  kind: 'linux'
  properties: {
    reserved: true
  }
}

var saConn = 'DefaultEndpointsProtocol=https;AccountName=${sa.name};EndpointSuffix=${environment().suffixes.storage};AccountKey=${sa.listKeys().keys[0].value}'

resource func 'Microsoft.Web/sites@2023-12-01' = {
  name: funcName
  location: location
  kind: 'functionapp,linux,container'
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    serverFarmId: plan.id
    httpsOnly: true
    siteConfig: {
      linuxFxVersion: 'DOCKER|${containerImage}'
      alwaysOn: false
      ftpsState: 'Disabled'
      appSettings: [
        { name: 'AzureWebJobsStorage', value: saConn }
        { name: 'FUNCTIONS_EXTENSION_VERSION', value: '~4' }
        { name: 'FUNCTIONS_WORKER_RUNTIME', value: 'custom' }
        { name: 'WEBSITES_ENABLE_APP_SERVICE_STORAGE', value: 'false' }
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: ai.properties.ConnectionString }
        { name: 'PF_BIND', value: '0.0.0.0:8080' }
        { name: 'PF_SUBSCRIPTION', value: subscriptionId }
        { name: 'PF_ARM_ENDPOINT', value: environment().resourceManager }
        { name: 'PF_ASSESSMENTS_API_VERSION', value: '2021-06-01' }
        { name: 'WEBSITES_PORT', value: '8080' }
        { name: 'RUST_LOG', value: 'info' }
      ]
    }
  }
}

output functionAppName string = func.name
output principalId string = func.identity.principalId
output webhookUrl string = 'https://${func.properties.defaultHostName}/events'
