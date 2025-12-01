const axios = require('axios');
const { DefaultAzureCredential } = require('@azure/identity');
const { SecretClient } = require('@azure/keyvault-secrets');

// Azure認証とKey Vaultクライアントの初期化
const credential = new DefaultAzureCredential();
const keyVaultUrl = process.env.KEY_VAULT_URL;
const secretClient = new SecretClient(keyVaultUrl, credential);

async function onedriveTest(req, context) {
    try {
        context.log('OneDriveテストが呼び出されました');

        // 初期化エラーのチェック
        if (!secretClient) {
            context.res = {
                status: 500,
                headers: {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                body: {
                    error: 'initialization_failed',
                    error_description: 'Azure Functionsの初期化に失敗しました。環境変数を確認してください。'
                }
            };
            return;
        }

        // リクエストボディの解析
        const requestBody = await req.json();
        const { userPrincipalName } = requestBody;

        if (!userPrincipalName) {
            context.res = {
                status: 400,
                headers: {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                body: {
                    error: 'invalid_request',
                    error_description: 'userPrincipalNameが必要です'
                }
            };
            return;
        }

        // Key Vaultからリフレッシュトークンを取得
        const refreshToken = await getRefreshTokenFromKeyVault(userPrincipalName, context);
        if (!refreshToken.success) {
            context.res = {
                status: 404,
                headers: {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                body: {
                    error: 'token_not_found',
                    error_description: refreshToken.error
                }
            };
            return;
        }

        // リフレッシュトークンを使用してアクセストークンを取得
        const tokenResponse = await refreshAccessToken(refreshToken.token, context);
        if (!tokenResponse.success) {
            context.res = {
                status: 401,
                headers: {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                body: {
                    error: 'token_refresh_failed',
                    error_description: tokenResponse.error
                }
            };
            return;
        }

        // 新しいリフレッシュトークンが返された場合、Key Vaultに保存（自動更新）
        if (tokenResponse.refresh_token && tokenResponse.refresh_token !== refreshToken.token) {
            const updateResult = await saveRefreshTokenToKeyVault(
                userPrincipalName,
                tokenResponse.refresh_token,
                context
            );
            if (!updateResult.success) {
                // 警告のみ（アクセストークンは取得できているので処理は続行）
                context.log.warn(`リフレッシュトークンの更新に失敗しました: ${updateResult.error}`);
            } else {
                context.log(`リフレッシュトークンを更新しました: ${userPrincipalName}`);
            }
        }

        // OneDriveにテストファイルを作成
        const fileResult = await createTestFileInOneDrive(tokenResponse.access_token, context);
        if (!fileResult.success) {
            context.res = {
                status: 500,
                headers: {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                body: {
                    error: 'file_creation_failed',
                    error_description: fileResult.error
                }
            };
            return;
        }

        // 共有リンクを作成
        const shareResult = await createShareLink(tokenResponse.access_token, fileResult.fileId, context);
        if (!shareResult.success) {
            context.res = {
                status: 500,
                headers: {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                body: {
                    error: 'share_link_failed',
                    error_description: shareResult.error
                }
            };
            return;
        }

        // 成功レスポンス
        context.log(`OneDriveテストが正常に完了しました: ${userPrincipalName}`);
        
        context.res = {
            status: 200,
            headers: {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*'
            },
            body: {
                status: 'Success',
                message: 'OneDriveファイル作成と共有リンク生成が正常に完了しました',
                results: {
                    fileId: fileResult.fileId,
                    fileName: fileResult.fileName,
                    shareLink: shareResult.shareLink,
                    userPrincipalName: userPrincipalName
                }
            }
        };

    } catch (error) {
        context.log.error('OneDriveテストで予期しないエラーが発生しました:', error);
        
        context.res = {
            status: 500,
            headers: {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*'
            },
            body: {
                error: 'internal_server_error',
                error_description: 'サーバー内部エラーが発生しました'
            }
        };
    }
}

// Key Vaultからリフレッシュトークンを取得する関数
async function getRefreshTokenFromKeyVault(userPrincipalName, context) {
    try {
        context.log(`Key Vaultからトークンを取得中: ${userPrincipalName}`);
        
        const secret = await secretClient.getSecret(userPrincipalName);
        
        return {
            success: true,
            token: secret.value
        };

    } catch (error) {
        context.log.error('Key Vault取得でエラーが発生しました:', {
            message: error.message,
            code: error.code,
            statusCode: error.statusCode,
            userPrincipalName: userPrincipalName
        });
        
        let errorMessage = 'Key Vaultからの取得に失敗しました';
        if (error.code === 'SecretNotFound') {
            errorMessage = `ユーザー ${userPrincipalName} のトークンが見つかりません`;
        } else if (error.code === 'Unauthorized') {
            errorMessage = 'Key Vaultへのアクセス権限がありません';
        } else if (error.code === 'Forbidden') {
            errorMessage = 'Key Vaultへのアクセスが拒否されました';
        }
        
        return {
            success: false,
            error: `${errorMessage}: ${error.message}`
        };
    }
}

// リフレッシュトークンを使用してアクセストークンを取得する関数
async function refreshAccessToken(refreshToken, context) {
    try {
        const tokenEndpoint = `https://login.microsoftonline.com/${process.env.TENANT_ID}/oauth2/v2.0/token`;
        
        const tokenData = {
            grant_type: 'refresh_token',
            refresh_token: refreshToken,
            client_id: process.env.CLIENT_ID,
            client_secret: process.env.CLIENT_SECRET,
            scope: 'https://graph.microsoft.com/User.Read https://graph.microsoft.com/Files.ReadWrite'
        };

        context.log('アクセストークンをリフレッシュ中...');
        
        const response = await axios.post(tokenEndpoint, tokenData, {
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            }
        });

        return {
            success: true,
            access_token: response.data.access_token,
            refresh_token: response.data.refresh_token,
            expires_in: response.data.expires_in
        };

    } catch (error) {
        context.log.error('トークンリフレッシュでエラーが発生しました:', {
            message: error.message,
            status: error.response?.status,
            data: error.response?.data
        });
        
        let errorMessage = 'トークンリフレッシュに失敗しました';
        if (error.response?.data?.error) {
            const errorData = error.response.data;
            if (errorData.error === 'invalid_grant') {
                errorMessage = 'リフレッシュトークンが無効です。再認証が必要です';
            } else if (errorData.error === 'invalid_client') {
                errorMessage = 'クライアント認証情報が無効です';
            } else if (errorData.error === 'invalid_scope') {
                errorMessage = '要求されたスコープが無効です';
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

// OneDriveにテストファイルを作成する関数
async function createTestFileInOneDrive(accessToken, context) {
    try {
        context.log('OneDriveにテストファイルを作成中...');
        
        const fileName = `検証テスト_${new Date().toISOString().replace(/[:.]/g, '-')}.txt`;
        const fileContent = `これは検証用のテストファイルです。
作成日時: ${new Date().toLocaleString('ja-JP')}
目的: ワンタイム同意モデルの検証
`;

        const response = await axios.put(
            `https://graph.microsoft.com/v1.0/me/drive/root:/${fileName}:/content`,
            fileContent,
            {
                headers: {
                    'Authorization': `Bearer ${accessToken}`,
                    'Content-Type': 'text/plain'
                }
            }
        );

        return {
            success: true,
            fileId: response.data.id,
            fileName: response.data.name,
            webUrl: response.data.webUrl
        };

    } catch (error) {
        context.log.error('OneDriveファイル作成でエラーが発生しました:', {
            message: error.message,
            status: error.response?.status,
            data: error.response?.data
        });
        
        let errorMessage = 'OneDriveファイル作成に失敗しました';
        if (error.response?.data?.error) {
            const errorData = error.response.data.error;
            if (errorData.code === 'accessDenied') {
                errorMessage = 'OneDriveへのアクセス権限がありません';
            } else if (errorData.code === 'quotaExceeded') {
                errorMessage = 'OneDriveの容量が不足しています';
            } else if (errorData.code === 'invalidRequest') {
                errorMessage = 'ファイル作成リクエストが無効です';
            } else {
                errorMessage = errorData.message || errorData.code;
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
        
        // ユーザーのUPNをシークレット名として使用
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

// 共有リンクを作成する関数
async function createShareLink(accessToken, fileId, context) {
    try {
        context.log('共有リンクを作成中...');
        
        const shareData = {
            type: 'view',
            scope: 'anonymous'
        };

        const response = await axios.post(
            `https://graph.microsoft.com/v1.0/me/drive/items/${fileId}/createLink`,
            shareData,
            {
                headers: {
                    'Authorization': `Bearer ${accessToken}`,
                    'Content-Type': 'application/json'
                }
            }
        );

        return {
            success: true,
            shareLink: response.data.link.webUrl
        };

    } catch (error) {
        context.log.error('共有リンク作成でエラーが発生しました:', {
            message: error.message,
            status: error.response?.status,
            data: error.response?.data,
            fileId: fileId
        });
        
        let errorMessage = '共有リンク作成に失敗しました';
        if (error.response?.data?.error) {
            const errorData = error.response.data.error;
            if (errorData.code === 'accessDenied') {
                errorMessage = 'ファイルへの共有権限がありません';
            } else if (errorData.code === 'itemNotFound') {
                errorMessage = '指定されたファイルが見つかりません';
            } else if (errorData.code === 'sharingNotSupported') {
                errorMessage = 'このファイルタイプは共有できません';
            } else {
                errorMessage = errorData.message || errorData.code;
            }
        }
        
        return {
            success: false,
            error: errorMessage
        };
    }
}

module.exports = onedriveTest;

