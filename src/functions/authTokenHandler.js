const { app } = require('@azure/functions');
const axios = require('axios');
const { DefaultAzureCredential } = require('@azure/identity');
const { SecretClient } = require('@azure/keyvault-secrets');

// Azure認証とKey Vaultクライアントの初期化
const credential = new DefaultAzureCredential();
const keyVaultUrl = process.env.KEY_VAULT_URL;
const secretClient = new SecretClient(keyVaultUrl, credential);

async function authTokenHandler(request, context) {
    try {
        context.log('認証トークンハンドラーが呼び出されました');

        let authCode, redirect_uri, code_verifier, state;
        let userInfo; // catch 節で参照するため外側に宣言

        // GETリクエストの場合（Microsoftからのリダイレクト）
        if (request.method === 'GET') {
            context.log('GETリクエストを受信（Microsoftからのリダイレクト）');

            // クエリパラメータから認可コードを取得
            authCode = request.query.get('code');
            state = request.query.get('state');
            const error = request.query.get('error');
            const errorDescription = request.query.get('error_description');

            // エラーチェック
            if (error) {
                context.log.error('認証エラー:', error, errorDescription);

                // エラーをTeamsに通知（stateパラメータから会話情報を取得）
                let stateData = null;
                if (state) {
                    try {
                        stateData = parseState(state);
                    } catch (e) {
                        context.log.warn('stateパラメータの解析に失敗:', e.message);
                    }
                }

                await sendErrorToTeams({
                    errorCode: error || 'authentication_error',
                    errorDescription: errorDescription || '認証エラーが発生しました',
                    userPrincipalName: null,
                    displayName: null,
                    conversationId: stateData?.conversationId || null,
                    serviceUrl: stateData?.serviceUrl || null
                }, context);

                return {
                    status: 400,
                    headers: {
                        'Content-Type': 'text/html',
                        'Access-Control-Allow-Origin': '*'
                    },
                    body: getErrorHtml(error, errorDescription)
                };
            }

            // redirect_uriは認証リンクで指定されたもの（環境変数から取得）
            const proto = request.headers.get('x-forwarded-proto') || 'https';
            const host = request.headers.get('host');
            const path = new URL(request.url).pathname;
            redirect_uri = process.env.REDIRECT_URI || `${proto}://${host}${path}`;

            // PKCEは固定リンクの場合は使わない（またはサーバー側で管理）
            code_verifier = null; // 固定リンクの場合はPKCEを使わない

            if (!authCode) {
                context.log.error('認可コードが提供されていません');

                // エラーをTeamsに通知（ユーザー情報は取得できない）
                await sendErrorToTeams({
                    errorCode: 'invalid_request',
                    errorDescription: '認可コードが必要です',
                    userPrincipalName: null,
                    displayName: null
                }, context);

                return {
                    status: 400,
                    headers: {
                        'Content-Type': 'text/html',
                        'Access-Control-Allow-Origin': '*'
                    },
                    body: getErrorHtml('invalid_request', '認可コードが必要です')
                };
            }
        }
        // POSTリクエストの場合（既存の処理）
        else if (request.method === 'POST') {
            context.log('POSTリクエストを受信');

            // リクエストボディの解析
            const requestBody = await request.json();
            authCode = requestBody.authCode;
            redirect_uri = requestBody.redirect_uri;
            code_verifier = requestBody.code_verifier;

            if (!authCode) {
                context.log.error('認可コードが提供されていません');
                return {
                    status: 400,
                    headers: {
                        'Content-Type': 'application/json',
                        'Access-Control-Allow-Origin': '*',
                        'Access-Control-Allow-Methods': 'POST, OPTIONS',
                        'Access-Control-Allow-Headers': 'Content-Type'
                    },
                    jsonBody: {
                        error: 'invalid_request',
                        error_description: '認可コードが必要です'
                    }
                };
            }
        } else {
            context.log.error('サポートされていないHTTPメソッド:', request.method);
            return {
                status: 405,
                headers: {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                jsonBody: {
                    error: 'method_not_allowed',
                    error_description: 'GETまたはPOSTメソッドのみサポートされています'
                }
            };
        }

        // トークン交換の実行
        const tokenResponse = await exchangeCodeForTokens(authCode, redirect_uri, code_verifier, context);

        if (!tokenResponse.success) {
            const errorResponse = {
                error: 'token_exchange_failed',
                error_description: tokenResponse.error
            };

            // エラーをTeamsに通知（stateパラメータから会話情報を取得）
            if (request.method === 'GET') {
                let stateData = null;
                if (state) {
                    try {
                        stateData = parseState(state);
                    } catch (e) {
                        context.log.warn('stateパラメータの解析に失敗:', e.message);
                    }
                }

                await sendErrorToTeams({
                    errorCode: 'token_exchange_failed',
                    errorDescription: tokenResponse.error,
                    userPrincipalName: null,
                    displayName: null,
                    conversationId: stateData?.conversationId || null,
                    serviceUrl: stateData?.serviceUrl || null
                }, context);
            }

            if (request.method === 'GET') {
                return {
                    status: 400,
                    headers: {
                        'Content-Type': 'text/html',
                        'Access-Control-Allow-Origin': '*'
                    },
                    body: getErrorHtml(errorResponse.error, errorResponse.error_description)
                };
            }

            return {
                status: 400,
                headers: {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                jsonBody: errorResponse
            };
        }

        // ユーザー情報の取得
        userInfo = await getUserInfo(tokenResponse.access_token, context);

        if (!userInfo.success) {
            const errorResponse = {
                error: 'user_info_failed',
                error_description: userInfo.error
            };

            // エラーをTeamsに通知（ユーザー情報は取得できない）
            if (request.method === 'GET') {
                await sendErrorToTeams({
                    errorCode: 'user_info_failed',
                    errorDescription: userInfo.error,
                    userPrincipalName: null,
                    displayName: null
                }, context);
            }

            if (request.method === 'GET') {
                return {
                    status: 400,
                    headers: {
                        'Content-Type': 'text/html',
                        'Access-Control-Allow-Origin': '*'
                    },
                    body: getErrorHtml(errorResponse.error, errorResponse.error_description)
                };
            }

            return {
                status: 400,
                headers: {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                jsonBody: errorResponse
            };
        }

        // リフレッシュトークンをKey Vaultに保存
        const saveResult = await saveRefreshTokenToKeyVault(
            userInfo.userPrincipalName,
            tokenResponse.refresh_token,
            context
        );

        if (!saveResult.success) {
            const errorResponse = {
                error: 'keyvault_save_failed',
                error_description: saveResult.error
            };

            // エラーをTeamsに通知（stateパラメータから会話情報を取得）
            if (request.method === 'GET') {
                let stateData = null;
                if (state) {
                    try {
                        stateData = parseState(state);
                    } catch (e) {
                        context.log.warn('stateパラメータの解析に失敗:', e.message);
                    }
                }

                await sendErrorToTeams({
                    errorCode: 'keyvault_save_failed',
                    errorDescription: saveResult.error,
                    userPrincipalName: userInfo.userPrincipalName,
                    displayName: userInfo.displayName,
                    conversationId: stateData?.conversationId || null,
                    serviceUrl: stateData?.serviceUrl || null
                }, context);
            }

            if (request.method === 'GET') {
                return {
                    status: 500,
                    headers: {
                        'Content-Type': 'text/html',
                        'Access-Control-Allow-Origin': '*'
                    },
                    body: getErrorHtml(errorResponse.error, errorResponse.error_description)
                };
            }

            return {
                status: 500,
                headers: {
                    'Content-Type': 'application/json',
                    'Access-Control-Allow-Origin': '*'
                },
                jsonBody: errorResponse
            };
        }

        // 成功レスポンス
        context.log(`ユーザー ${userInfo.displayName} のトークンが正常に保存されました`);

        // GETリクエストの場合はHTMLレスポンス、POSTリクエストの場合はJSONレスポンス
        if (request.method === 'GET') {
            // stateパラメータがある場合はTeamsにメッセージを送信
            if (state) {
                try {
                    const stateData = parseState(state);
                    if (stateData && stateData.conversationId && stateData.serviceUrl) {
                        // Teams Bot APIを直接呼び出してメッセージを送信
                        await sendMessageToTeams({
                            conversationId: stateData.conversationId,
                            serviceUrl: stateData.serviceUrl,
                            userId: stateData.userId,
                            message: `✅ 認証が完了しました！\nユーザー: ${userInfo.displayName}\nOneDriveへのアクセスが可能になりました。`,
                            userPrincipalName: userInfo.userPrincipalName,
                            displayName: userInfo.displayName,
                            sendAsDM: false  // stateパラメータがある場合はチャネルに送信
                        }, context);
                    }
                } catch (error) {
                    // stateパラメータの処理に失敗しても、認証は成功しているので続行
                    context.log.warn('stateパラメータの処理に失敗しました（Teams通知はスキップ）:', error.message);
                }
            } else {
                // stateパラメータがない場合、Teams通知はスキップ
                // （conversationIdとserviceUrlが必要なため）
                context.log.warn('stateパラメータがないため、Teams通知をスキップします。');
            }

            return {
                status: 200,
                headers: {
                    'Content-Type': 'text/html',
                    'Access-Control-Allow-Origin': '*'
                },
                body: getSuccessHtml(userInfo.displayName, userInfo.userPrincipalName)
            };
        }

        return {
            status: 200,
            headers: {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*'
            },
            jsonBody: {
                status: 'Success',
                message: `ユーザー ${userInfo.displayName} のトークンが正常に保存されました`,
                user: {
                    displayName: userInfo.displayName,
                    userPrincipalName: userInfo.userPrincipalName
                }
            }
        };
    } catch (error) {
        context.log.error('予期しないエラーが発生しました:', error);

        const errorResponse = {
            error: 'internal_server_error',
            error_description: 'サーバー内部エラーが発生しました'
        };

        // エラーをTeamsに通知（可能であればユーザー情報を含める）
        if (request.method === 'GET') {
            let userPrincipalName = null;
            let displayName = null;

            try {
                // エラー発生前に取得できたユーザー情報があれば使用
                if (typeof userInfo !== 'undefined' && userInfo && userInfo.userPrincipalName) {
                    userPrincipalName = userInfo.userPrincipalName;
                    displayName = userInfo.displayName;
                }
            } catch (e) {
                // ユーザー情報の取得に失敗しても続行
            }

            await sendErrorToTeams({
                errorCode: 'internal_server_error',
                errorDescription: 'サーバー内部エラーが発生しました',
                userPrincipalName,
                displayName
            }, context);
        }

        if (request.method === 'GET') {
            return {
                status: 500,
                headers: {
                    'Content-Type': 'text/html',
                    'Access-Control-Allow-Origin': '*'
                },
                body: getErrorHtml(errorResponse.error, errorResponse.error_description)
            };
        }

        return {
            status: 500,
            headers: {
                'Content-Type': 'application/json',
                'Access-Control-Allow-Origin': '*'
            },
            jsonBody: errorResponse
        };
    }
}

// 認可コードをトークンに交換する関数
async function exchangeCodeForTokens(authCode, redirectUri, codeVerifier, context) {
    try {
        const tokenEndpoint = `https://login.microsoftonline.com/${process.env.TENANT_ID}/oauth2/v2.0/token`;

        const tokenData = {
            grant_type: 'authorization_code',
            code: authCode,
            client_id: process.env.CLIENT_ID,
            client_secret: process.env.CLIENT_SECRET,
            redirect_uri: redirectUri
        };

        // PKCEが提供されている場合のみ追加
        if (codeVerifier) {
            tokenData.code_verifier = codeVerifier;
        }

        context.log('トークン交換を実行中...');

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
        context.log.error('トークン交換でエラーが発生しました:', error.response?.data || error.message);
        return {
            success: false,
            error: error.response?.data?.error_description || 'トークン交換に失敗しました'
        };
    }
}

// Microsoft Graph APIからユーザー情報を取得する関数
async function getUserInfo(accessToken, context) {
    try {
        context.log('ユーザー情報を取得中...');

        const response = await axios.get('https://graph.microsoft.com/v1.0/me', {
            headers: {
                Authorization: `Bearer ${accessToken}`,
                'Content-Type': 'application/json'
            }
        });

        return {
            success: true,
            displayName: response.data.displayName,
            userPrincipalName: response.data.userPrincipalName,
            id: response.data.id
        };
    } catch (error) {
        context.log.error('ユーザー情報取得でエラーが発生しました:', error.response?.data || error.message);
        return {
            success: false,
            error: error.response?.data?.error?.message || 'ユーザー情報の取得に失敗しました'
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
                user: userPrincipalName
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

// HTMLレスポンスを生成する関数
function getSuccessHtml(displayName, userPrincipalName) {
    return `<!DOCTYPE html>
<html lang="ja">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>認証完了</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            margin: 0;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
        }
        .container {
            background: white;
            padding: 2rem;
            border-radius: 10px;
            box-shadow: 0 10px 25px rgba(0,0,0,0.2);
            text-align: center;
            max-width: 500px;
        }
        .success-icon {
            font-size: 4rem;
            color: #4caf50;
            margin-bottom: 1rem;
        }
        h1 {
            color: #333;
            margin-bottom: 1rem;
        }
        p {
            color: #666;
            line-height: 1.6;
        }
        .user-info {
            background: #f5f5f5;
            padding: 1rem;
            border-radius: 5px;
            margin: 1rem 0;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="success-icon">✅</div>
        <h1>認証完了</h1>
        <p>認証が正常に完了しました。</p>
        <div class="user-info">
            <p><strong>ユーザー名:</strong> ${escapeHtml(displayName)}</p>
            <p><strong>メールアドレス:</strong> ${escapeHtml(userPrincipalName)}</p>
        </div>
        <p>OneDriveへのアクセスが可能になりました。</p>
        <p>このページを閉じて、Teamsに戻ってください。</p>
    </div>
</body>
</html>`;
}

function getErrorHtml(error, errorDescription) {
    return `<!DOCTYPE html>
<html lang="ja">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>認証エラー</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
            margin: 0;
            background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%);
        }
        .container {
            background: white;
            padding: 2rem;
            border-radius: 10px;
            box-shadow: 0 10px 25px rgba(0,0,0,0.2);
            text-align: center;
            max-width: 500px;
        }
        .error-icon {
            font-size: 4rem;
            color: #f44336;
            margin-bottom: 1rem;
        }
        h1 {
            color: #333;
            margin-bottom: 1rem;
        }
        p {
            color: #666;
            line-height: 1.6;
        }
        .error-info {
            background: #ffebee;
            padding: 1rem;
            border-radius: 5px;
            margin: 1rem 0;
            border-left: 4px solid #f44336;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="error-icon">❌</div>
        <h1>認証エラー</h1>
        <p>認証処理中にエラーが発生しました。</p>
        <div class="error-info">
            <p><strong>エラー:</strong> ${escapeHtml(error)}</p>
            <p><strong>詳細:</strong> ${escapeHtml(errorDescription || 'エラーの詳細はありません')}</p>
        </div>
        <p>もう一度お試しいただくか、管理者にお問い合わせください。</p>
    </div>
</body>
</html>`;
}

function escapeHtml(text) {
    if (!text) return '';
    const map = {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#039;'
    };
    return text.replace(/[&<>"']/g, m => map[m]);
}

// stateパラメータを解析する関数（簡易版）
function parseState(state) {
    try {
        // stateパラメータは暗号化されている想定
        // 現時点では簡易的にBase64デコード（後で暗号化実装）
        const decoded = Buffer.from(state, 'base64').toString('utf-8');
        return JSON.parse(decoded);
    } catch (error) {
        // パースに失敗した場合はnullを返す
        return null;
    }
}

// Bot Framework Tokenを取得する関数
async function getBotFrameworkToken(context) {
    const botId = process.env.BOT_ID;
    const botPassword = process.env.BOT_PASSWORD;

    if (!botId || !botPassword) {
        context.log.warn('BOT_IDまたはBOT_PASSWORDが設定されていません。Teams通知をスキップします。');
        return null;
    }

    try {
        const tokenEndpoint = 'https://login.microsoftonline.com/botframework.com/oauth2/v2.0/token';

        const tokenData = new URLSearchParams({
            grant_type: 'client_credentials',
            client_id: botId,
            client_secret: botPassword,
            scope: 'https://api.botframework.com/.default'
        });

        context.log('Bot Framework Tokenを取得中...');

        const response = await axios.post(tokenEndpoint, tokenData.toString(), {
            headers: {
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            timeout: 10000
        });

        if (response.data && response.data.access_token) {
            context.log('Bot Framework Tokenの取得に成功しました');
            return response.data.access_token;
        }

        context.log.error('Bot Framework Tokenの取得に失敗: レスポンスにaccess_tokenがありません');
        return null;
    } catch (error) {
        context.log.error('Bot Framework Tokenの取得に失敗しました:', error.message);
        return null;
    }
}

// Teams Bot APIを直接呼び出してメッセージを送信する関数
async function sendMessageToTeams({ conversationId, serviceUrl, userId, message, userPrincipalName, displayName, sendAsDM }, context) {
    // Bot Framework Tokenを取得
    const botToken = await getBotFrameworkToken(context);
    if (!botToken) {
        context.log.warn('Bot Framework Tokenが取得できませんでした。Teams通知をスキップします。');
        return;
    }

    try {
        // DM送信の場合は、conversationIdを作成する必要がある
        let targetConversationId = conversationId;

        if (sendAsDM && userPrincipalName) {
            context.log.warn('DM送信は現在サポートされていません。チャネル送信にフォールバックします。');
            return;
        }

        if (!targetConversationId || !serviceUrl) {
            context.log.warn('conversationIdまたはserviceUrlが指定されていません。Teams通知をスキップします。');
            return;
        }

        // Teams Bot APIのエンドポイント
        const teamsApiUrl = `${serviceUrl}v3/conversations/${targetConversationId}/activities`;

        context.log(`Teams Bot APIにメッセージを送信: ${teamsApiUrl}`);

        const messagePayload = {
            type: 'message',
            text: message
        };

        await axios.post(teamsApiUrl, messagePayload, {
            headers: {
                Authorization: `Bearer ${botToken}`,
                'Content-Type': 'application/json'
            },
            timeout: 10000
        });

        context.log('Teams Bot APIへのメッセージ送信が成功しました');
    } catch (error) {
        // Teams送信に失敗しても、認証は成功しているので続行
        context.log.error('Teams Bot APIへのメッセージ送信に失敗しました:', error.message);
        if (error.response) {
            context.log.error('エラーレスポンス:', error.response.status, error.response.data);
        }
        // エラーを再スローしない（認証処理は続行）
    }
}

// エラーをTeamsに通知する関数
async function sendErrorToTeams({ errorCode, errorDescription, userPrincipalName, displayName, conversationId, serviceUrl }, context) {
    // Bot Framework Tokenを取得
    const botToken = await getBotFrameworkToken(context);
    if (!botToken) {
        context.log.warn('Bot Framework Tokenが取得できませんでした。エラー通知をスキップします。');
        return;
    }

    try {
        context.log(`エラーをTeamsに通知: ${errorCode}`);

        const errorMessage = `❌ 認証エラーが発生しました\n\nエラーコード: ${errorCode}\nエラー内容: ${errorDescription}\n\nもう一度お試しいただくか、管理者にお問い合わせください。`;

        // conversationIdとserviceUrlが指定されている場合のみ送信
        if (conversationId && serviceUrl) {
            const teamsApiUrl = `${serviceUrl}v3/conversations/${conversationId}/activities`;

            const messagePayload = {
                type: 'message',
                text: errorMessage
            };

            await axios.post(teamsApiUrl, messagePayload, {
                headers: {
                    Authorization: `Bearer ${botToken}`,
                    'Content-Type': 'application/json'
                },
                timeout: 10000
            });

            context.log('エラー通知が成功しました');
        } else {
            context.log.warn('conversationIdまたはserviceUrlが指定されていません。エラー通知をスキップします。');
        }
    } catch (error) {
        // エラー通知に失敗しても、元のエラー処理は続行
        context.log.error('エラー通知に失敗しました:', error.message);
    }
}

app.http('authTokenHandler', {
    methods: ['GET', 'POST'],
    authLevel: 'anonymous',
    handler: authTokenHandler
});


