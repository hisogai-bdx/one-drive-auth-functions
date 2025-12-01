const axios = require('axios');
const { DefaultAzureCredential } = require('@azure/identity');
const { SecretClient } = require('@azure/keyvault-secrets');

// Azure認証とKey Vaultクライアントの初期化
const credential = new DefaultAzureCredential();
const keyVaultUrl = process.env.KEY_VAULT_URL;
const secretClient = new SecretClient(keyVaultUrl, credential);

async function tokenRefreshScheduler(myTimer, context) {
    try {
        context.log('定期トークン更新スケジューラーが実行されました');

        // Key Vaultからすべてのリフレッシュトークンを取得
        const refreshTokens = await getAllRefreshTokensFromKeyVault(context);
        
        if (refreshTokens.length === 0) {
            context.log('更新対象のトークンがありません');
            return;
        }

        context.log(`更新対象のトークン数: ${refreshTokens.length}`);

        // 各ユーザーのトークンを更新
        let successCount = 0;
        let failureCount = 0;
        const errors = [];

        for (const tokenInfo of refreshTokens) {
            try {
                const result = await refreshUserToken(tokenInfo.userPrincipalName, tokenInfo.refreshToken, context);
                
                if (result.success) {
                    successCount++;
                    context.log(`✅ トークンを更新しました: ${tokenInfo.userPrincipalName}`);
                } else {
                    failureCount++;
                    errors.push({
                        userPrincipalName: tokenInfo.userPrincipalName,
                        error: result.error
                    });
                    context.log.warn(`⚠️ トークン更新に失敗しました: ${tokenInfo.userPrincipalName} - ${result.error}`);
                }
            } catch (error) {
                failureCount++;
                errors.push({
                    userPrincipalName: tokenInfo.userPrincipalName,
                    error: error.message
                });
                context.log.error(`❌ トークン更新でエラーが発生しました: ${tokenInfo.userPrincipalName} - ${error.message}`);
            }
        }

        // 結果をログに記録
        context.log(`定期トークン更新が完了しました。成功: ${successCount}, 失敗: ${failureCount}`);
        
        if (errors.length > 0) {
            context.log.warn('更新に失敗したトークン:', JSON.stringify(errors, null, 2));
        }

    } catch (error) {
        context.log.error('定期トークン更新スケジューラーでエラーが発生しました:', error);
    }
}

// Key Vaultからすべてのリフレッシュトークンを取得する関数
async function getAllRefreshTokensFromKeyVault(context) {
    try {
        context.log('Key Vaultからすべてのトークンを取得中...');
        
        const refreshTokens = [];
        
        // Key Vaultからすべてのシークレットを取得
        const secrets = secretClient.listPropertiesOfSecrets();
        
        for await (const secretProperties of secrets) {
            // タグでフィルタリング（onedrive_refresh_tokenのタグがあるもののみ）
            if (secretProperties.tags && secretProperties.tags.purpose === 'onedrive_refresh_token') {
                try {
                    // シークレットの値を取得
                    const secret = await secretClient.getSecret(secretProperties.name);
                    
                    refreshTokens.push({
                        userPrincipalName: secretProperties.name,
                        refreshToken: secret.value,
                        updatedAt: secretProperties.tags?.updated_at || secretProperties.updatedOn?.toISOString()
                    });
                } catch (error) {
                    context.log.warn(`シークレットの取得に失敗しました: ${secretProperties.name} - ${error.message}`);
                }
            }
        }

        context.log(`取得したトークン数: ${refreshTokens.length}`);
        return refreshTokens;

    } catch (error) {
        context.log.error('Key Vaultからのトークン取得でエラーが発生しました:', error.message);
        return [];
    }
}

// ユーザーのリフレッシュトークンを更新する関数
async function refreshUserToken(userPrincipalName, refreshToken, context) {
    try {
        context.log(`トークンを更新中: ${userPrincipalName}`);
        
        // リフレッシュトークンからアクセストークンを取得
        const tokenEndpoint = `https://login.microsoftonline.com/${process.env.TENANT_ID}/oauth2/v2.0/token`;
        
        const tokenData = {
            grant_type: 'refresh_token',
            refresh_token: refreshToken,
            client_id: process.env.CLIENT_ID,
            client_secret: process.env.CLIENT_SECRET,
            scope: 'https://graph.microsoft.com/User.Read https://graph.microsoft.com/Files.ReadWrite offline_access'
        };

        const response = await axios.post(tokenEndpoint, tokenData, {
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            }
        });

        // 新しいリフレッシュトークンが返された場合、Key Vaultに保存
        if (response.data.refresh_token && response.data.refresh_token !== refreshToken) {
            const updateResult = await saveRefreshTokenToKeyVault(
                userPrincipalName,
                response.data.refresh_token,
                context
            );
            
            if (!updateResult.success) {
                return {
                    success: false,
                    error: `Key Vaultへの保存に失敗しました: ${updateResult.error}`
                };
            }
            
            return {
                success: true,
                message: 'トークンが正常に更新されました'
            };
        } else {
            // 新しいリフレッシュトークンが返されなかった場合（通常は発生しない）
            return {
                success: true,
                message: 'トークンは既に最新です'
            };
        }

    } catch (error) {
        context.log.error(`トークン更新でエラーが発生しました: ${userPrincipalName}`, {
            message: error.message,
            status: error.response?.status,
            data: error.response?.data
        });
        
        let errorMessage = 'トークン更新に失敗しました';
        if (error.response?.data?.error) {
            const errorData = error.response.data;
            if (errorData.error === 'invalid_grant') {
                errorMessage = 'リフレッシュトークンが無効です。再認証が必要です';
            } else if (errorData.error === 'invalid_client') {
                errorMessage = 'クライアント認証情報が無効です';
            } else {
                errorMessage = errorData.error_description || errorData.error;
            }
        }
        
        return {
            success: false,
            error: errorMessage
        };
    }
}

// リフレッシュトークンをKey Vaultに保存する関数
async function saveRefreshTokenToKeyVault(userPrincipalName, refreshToken, context) {
    try {
        context.log(`Key Vaultにトークンを保存中: ${userPrincipalName}`);
        
        const secretName = userPrincipalName;
        
        await secretClient.setSecret(secretName, refreshToken, {
            tags: {
                purpose: 'onedrive_refresh_token',
                created_at: new Date().toISOString(),
                user: userPrincipalName,
                updated_at: new Date().toISOString()
            }
        });

        context.log(`トークンが正常に保存されました: ${secretName}`);
        
        return {
            success: true
        };

    } catch (error) {
        context.log.error('Key Vault保存でエラーが発生しました:', error.message);
        return {
            success: false,
            error: `Key Vaultへの保存に失敗しました: ${error.message}`
        };
    }
}

module.exports = tokenRefreshScheduler;

