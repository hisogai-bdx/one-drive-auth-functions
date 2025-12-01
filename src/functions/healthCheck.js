const { app } = require('@azure/functions');
const { DefaultAzureCredential } = require('@azure/identity');
const { SecretClient } = require('@azure/keyvault-secrets');

// 環境変数の検証
function validateEnvironmentVariables() {
    const requiredVars = [
        { name: 'KEY_VAULT_URL', description: 'Azure Key VaultのURL' },
        { name: 'TENANT_ID', description: 'Azure ADテナントID' },
        { name: 'CLIENT_ID', description: 'Azure ADアプリケーションID' },
        { name: 'CLIENT_SECRET', description: 'Azure ADアプリケーションシークレット' }
    ];

    const missingVars = requiredVars.filter(varInfo => !process.env[varInfo.name]);

    if (missingVars.length > 0) {
        const missingList = missingVars.map(v => `${v.name} (${v.description})`).join(', ');
        throw new Error(`必要な環境変数が設定されていません: ${missingList}`);
    }

    // 環境変数の形式検証
    const keyVaultUrl = process.env.KEY_VAULT_URL;
    if (!keyVaultUrl.startsWith('https://') || !keyVaultUrl.includes('.vault.azure.net')) {
        throw new Error('KEY_VAULT_URLは有効なAzure Key VaultのURLである必要があります');
    }

    const tenantId = process.env.TENANT_ID;
    if (!tenantId.match(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i)) {
        throw new Error('TENANT_IDは有効なGUID形式である必要があります');
    }
}

// Azure認証とKey Vaultクライアントの初期化
let credential;
let secretClient;

try {
    validateEnvironmentVariables();
    credential = new DefaultAzureCredential();
    const keyVaultUrl = process.env.KEY_VAULT_URL;
    secretClient = new SecretClient(keyVaultUrl, credential);
    // 初期化結果のログは HTTP レスポンスで返すのでここでは console のみに留める
    // eslint-disable-next-line no-console
    console.log('環境変数の検証とKey Vaultクライアントの初期化が完了しました');
} catch (error) {
    // eslint-disable-next-line no-console
    console.error('初期化エラー:', error.message);
}

app.http('healthCheck', {
    methods: ['GET'],
    authLevel: 'anonymous',
    handler: async (_request, context) => {
        try {
            const envStatus = {
                KEY_VAULT_URL: process.env.KEY_VAULT_URL ? '設定済み' : '未設定',
                TENANT_ID: process.env.TENANT_ID ? '設定済み' : '未設定',
                CLIENT_ID: process.env.CLIENT_ID ? '設定済み' : '未設定',
                CLIENT_SECRET: process.env.CLIENT_SECRET ? '設定済み' : '未設定'
            };

            const isHealthy = Object.values(envStatus).every(status => status === '設定済み');

            context.log('Health check executed', {
                status: isHealthy ? 'healthy' : 'unhealthy'
            });

            return {
                status: isHealthy ? 200 : 500,
                jsonBody: {
                    status: isHealthy ? 'healthy' : 'unhealthy',
                    environment: envStatus,
                    secretClient: secretClient ? '初期化済み' : '未初期化',
                    timestamp: new Date().toISOString()
                }
            };
        } catch (error) {
            context.log.error('Health check error', error);

            return {
                status: 500,
                jsonBody: {
                    status: 'error',
                    error: error.message,
                    timestamp: new Date().toISOString()
                }
            };
        }
    }
});


