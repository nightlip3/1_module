<?php
header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: POST, GET, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization');

// Обрабатываем предварительные запросы CORS
if ($_SERVER['REQUEST_METHOD'] == 'OPTIONS') {
    exit(0);
}

$action = $_GET['action'] ?? '';

// Путь к файлу с пользователями
$usersFile = __DIR__ . '/users.json';

// Создаем файл пользователей, если его нет
if (!file_exists($usersFile)) {
    file_put_contents($usersFile, json_encode([
        'users' => [
            [
                'id' => 1,
                'username' => 'admin',
                'email' => 'admin@example.com',
                'password' => password_hash('admin123', PASSWORD_DEFAULT),
                'name' => 'Администратор',
                'created_at' => date('Y-m-d H:i:s')
            ],
            [
                'id' => 2,
                'username' => 'user',
                'email' => 'user@example.com',
                'password' => password_hash('user123', PASSWORD_DEFAULT),
                'name' => 'Пользователь',
                'created_at' => date('Y-m-d H:i:s')
            ]
        ]
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
}

// Читаем данные пользователей
$data = json_decode(file_get_contents($usersFile), true);
$users = $data['users'] ?? [];

function saveUsers($users) {
    global $usersFile;
    file_put_contents($usersFile, json_encode([
        'users' => $users
    ], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
}

function generateToken($user) {
    $payload = [
        'user_id' => $user['id'],
        'username' => $user['username'],
        'exp' => time() + (24 * 60 * 60) // Токен на 24 часа
    ];
    
    // Простой токен (в реальном приложении используйте JWT)
    return base64_encode(json_encode($payload));
}

function validateToken($token) {
    $decoded = json_decode(base64_decode($token), true);
    if (!$decoded || !isset($decoded['exp'])) {
        return false;
    }
    
    // Проверяем срок действия
    return $decoded['exp'] > time();
}

switch ($action) {
    case 'register':
        handleRegister();
        break;
        
    case 'login':
        handleLogin();
        break;
        
    case 'validate':
        handleValidate();
        break;
        
    default:
        echo json_encode([
            'success' => false,
            'message' => 'Неизвестное действие'
        ]);
        break;
}

function handleRegister() {
    global $users;
    
    $input = json_decode(file_get_contents('php://input'), true);
    
    if (!$input) {
        echo json_encode([
            'success' => false,
            'message' => 'Неверные данные'
        ]);
        return;
    }
    
    $username = trim($input['username'] ?? '');
    $email = trim($input['email'] ?? '');
    $password = $input['password'] ?? '';
    $name = trim($input['name'] ?? '');
    
    // Проверки
    if (empty($username) || empty($email) || empty($password)) {
        echo json_encode([
            'success' => false,
            'message' => 'Заполните все обязательные поля'
        ]);
        return;
    }
    
    if (strlen($password) < 6) {
        echo json_encode([
            'success' => false,
            'message' => 'Пароль должен быть не менее 6 символов'
        ]);
        return;
    }
    
    // Проверяем, не занят ли username
    foreach ($users as $user) {
        if ($user['username'] === $username) {
            echo json_encode([
                'success' => false,
                'message' => 'Имя пользователя уже занято'
            ]);
            return;
        }
        
        if ($user['email'] === $email) {
            echo json_encode([
                'success' => false,
                'message' => 'Email уже используется'
            ]);
            return;
        }
    }
    
    // Создаем нового пользователя
    $newUser = [
        'id' => count($users) + 1,
        'username' => $username,
        'email' => $email,
        'password' => password_hash($password, PASSWORD_DEFAULT),
        'name' => $name ?: $username,
        'created_at' => date('Y-m-d H:i:s')
    ];
    
    $users[] = $newUser;
    saveUsers($users);
    
    // Генерируем токен
    $token = generateToken($newUser);
    
    echo json_encode([
        'success' => true,
        'message' => 'Регистрация успешна',
        'token' => $token,
        'user' => [
            'id' => $newUser['id'],
            'username' => $newUser['username'],
            'name' => $newUser['name'],
            'email' => $newUser['email']
        ]
    ]);
}

function handleLogin() {
    global $users;
    
    $input = json_decode(file_get_contents('php://input'), true);
    
    if (!$input) {
        echo json_encode([
            'success' => false,
            'message' => 'Неверные данные'
        ]);
        return;
    }
    
    $username = trim($input['username'] ?? '');
    $password = $input['password'] ?? '';
    
    if (empty($username) || empty($password)) {
        echo json_encode([
            'success' => false,
            'message' => 'Заполните все поля'
        ]);
        return;
    }
    
    // Ищем пользователя
    $user = null;
    foreach ($users as $u) {
        if ($u['username'] === $username || $u['email'] === $username) {
            $user = $u;
            break;
        }
    }
    
    if (!$user) {
        echo json_encode([
            'success' => false,
            'message' => 'Пользователь не найден'
        ]);
        return;
    }
    
    // Проверяем пароль
    if (!password_verify($password, $user['password'])) {
        echo json_encode([
            'success' => false,
            'message' => 'Неверный пароль'
        ]);
        return;
    }
    
    // Генерируем токен
    $token = generateToken($user);
    
    echo json_encode([
        'success' => true,
        'message' => 'Вход выполнен успешно',
        'token' => $token,
        'user' => [
            'id' => $user['id'],
            'username' => $user['username'],
            'name' => $user['name'],
            'email' => $user['email']
        ]
    ]);
}

function handleValidate() {
    $headers = getallheaders();
    $authHeader = $headers['Authorization'] ?? '';
    
    if (!$authHeader) {
        echo json_encode([
            'success' => false,
            'valid' => false,
            'message' => 'Токен не предоставлен'
        ]);
        return;
    }
    
    // Убираем "Bearer " если есть
    $token = str_replace('Bearer ', '', $authHeader);
    
    if (validateToken($token)) {
        echo json_encode([
            'success' => true,
            'valid' => true,
            'message' => 'Токен валиден'
        ]);
    } else {
        echo json_encode([
            'success' => false,
            'valid' => false,
            'message' => 'Недействительный токен'
        ]);
    }
}
?>
