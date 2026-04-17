// =============================================================================
// Powderfinger — Deploy-Time Shift-Left reference deployment.
//
// Subscription-scoped Bicep template that provisions:
//   * Resource group
//   * Linux Consumption Function App running the powderfinger container
//   * System-assigned managed identity, granted:
//       - Reader on the subscription
//       - A custom role with Microsoft.Security/assessments/write
//   * Application Insights (workspace-based) for observability
//   * Event Grid system topic on the subscription
//   * Event subscription filtered to Microsoft.Resources.ResourceWriteSuccess,
//     delivered as a webhook to /events on the Function App
//
// Usage:
//   az deployment sub create \
//     --location eastus \
//     --template-file examples/shift-left/main.bicep \
//     --parameters subscriptionId=$(az account show --query id -o tsv) \
//                  namePrefix=pfshiftleft
// =============================================================================

targetScope = 'subscription'

@description('Azure region for all regional resources.')
param location string = deployment().location

@description('Lowercase prefix (≤ 12 chars) used for naming.')
@maxLength(12)
param namePrefix string = 'pfshiftleft'

@description('Container image hosting `powderfinger serve`.')
param containerImage string = 'ghcr.io/microsoft/powderfinger:latest'

@description('Subscription ID the Event Grid system topic is bound to.')
param subscriptionId string = subscription().subscriptionId

@description('Resource group to create / use.')
param resourceGroupName string = '${namePrefix}-rg'

var unique = uniqueString(subscription().subscriptionId, namePrefix)
var funcName = '${namePrefix}-fn-${unique}'
var planName = '${namePrefix}-plan-${unique}'
var saName = toLower(replace('${namePrefix}sa${unique}', '-', ''))
var aiName = '${namePrefix}-ai-${unique}'
var lawName = '${namePrefix}-law-${unique}'
var topicName = '${namePrefix}-egtopic-${unique}'
var subName = '${namePrefix}-egsub-${unique}'
var customRoleName = guid(subscription().id, namePrefix, 'pf-defender-write')

resource rg 'Microsoft.Resources/resourceGroups@2024-03-01' = {
  name: resourceGroupName
  location: location
}

module workload 'modules/workload.bicep' = {
  name: 'pf-shift-left-workload'
  scope: rg
  params: {
    location: location
    funcName: funcName
    planName: planName
    saName: saName
    aiName: aiName
    lawName: lawName
    containerImage: containerImage
    subscriptionId: subscriptionId
  }
}

// Custom role: minimum surface to PUT Defender custom assessments.
resource defenderWriteRole 'Microsoft.Authorization/roleDefinitions@2022-04-01' = {
  name: customRoleName
  scope: subscription()
  properties: {
    roleName: 'Powderfinger Defender Assessment Writer (${namePrefix})'
    description: 'Allows Powderfinger shift-left server to PUT Microsoft.Security/assessments.'
    type: 'CustomRole'
    permissions: [
      {
        actions: [
          'Microsoft.Security/assessments/write'
          'Microsoft.Security/assessments/read'
          'Microsoft.Security/assessmentMetadata/read'
        ]
        notActions: []
        dataActions: []
        notDataActions: []
      }
    ]
    assignableScopes: [
      subscription().id
    ]
  }
}

// Reader at subscription scope — needed for ARM GET on every resource.
resource readerAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(subscription().id, funcName, 'reader')
  scope: subscription()
  properties: {
    // acdd72a7-3385-48ef-bd42-f606fba81ae7 is the built-in Reader role.
    roleDefinitionId: subscriptionResourceId(
      'Microsoft.Authorization/roleDefinitions',
      'acdd72a7-3385-48ef-bd42-f606fba81ae7'
    )
    principalId: workload.outputs.principalId
    principalType: 'ServicePrincipal'
  }
}

resource defenderWriteAssignment 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(subscription().id, funcName, 'defender-write')
  scope: subscription()
  properties: {
    roleDefinitionId: defenderWriteRole.id
    principalId: workload.outputs.principalId
    principalType: 'ServicePrincipal'
  }
}

// Event Grid system topic on the subscription itself.
resource systemTopic 'Microsoft.EventGrid/systemTopics@2024-06-01-preview' = {
  name: topicName
  location: 'global'
  properties: {
    source: '/subscriptions/${subscriptionId}'
    topicType: 'Microsoft.Resources.Subscriptions'
  }
}

resource eventSub 'Microsoft.EventGrid/systemTopics/eventSubscriptions@2024-06-01-preview' = {
  parent: systemTopic
  name: subName
  properties: {
    destination: {
      endpointType: 'WebHook'
      properties: {
        endpointUrl: workload.outputs.webhookUrl
        maxEventsPerBatch: 10
        preferredBatchSizeInKilobytes: 64
      }
    }
    filter: {
      includedEventTypes: [
        'Microsoft.Resources.ResourceWriteSuccess'
      ]
    }
    eventDeliverySchema: 'CloudEventSchemaV1_0'
    retryPolicy: {
      maxDeliveryAttempts: 30
      eventTimeToLiveInMinutes: 1440
    }
  }
}

output functionAppName string = workload.outputs.functionAppName
output webhookUrl string = workload.outputs.webhookUrl
output appInsightsName string = aiName
output systemTopicName string = topicName
output eventSubscriptionName string = subName
