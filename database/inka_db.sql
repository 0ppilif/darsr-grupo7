CREATE TABLE IF NOT EXISTS productos (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nombre VARCHAR(120) NOT NULL,
    descripcion TEXT NOT NULL,
    precio INT NOT NULL,
    stock INT NOT NULL DEFAULT 0
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS clientes (
    id INT AUTO_INCREMENT PRIMARY KEY,
    nombre VARCHAR(150) NOT NULL,
    rut VARCHAR(20) NOT NULL,
    email VARCHAR(150) NOT NULL,
    telefono VARCHAR(30) NOT NULL,
    direccion VARCHAR(255) NOT NULL,
    creado TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS pedidos (
    id INT AUTO_INCREMENT PRIMARY KEY,
    cliente_id INT NOT NULL,
    fecha DATETIME DEFAULT CURRENT_TIMESTAMP,
    total INT NOT NULL,
    estado VARCHAR(40) NOT NULL DEFAULT 'Pendiente',
    CONSTRAINT fk_pedidos_cliente FOREIGN KEY (cliente_id) REFERENCES clientes(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS detalle_pedido (
    id INT AUTO_INCREMENT PRIMARY KEY,
    pedido_id INT NOT NULL,
    producto_id INT NOT NULL,
    cantidad INT NOT NULL,
    precio INT NOT NULL,
    CONSTRAINT fk_detalle_pedido FOREIGN KEY (pedido_id) REFERENCES pedidos(id),
    CONSTRAINT fk_detalle_producto FOREIGN KEY (producto_id) REFERENCES productos(id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT INTO productos (nombre, descripcion, precio, stock) VALUES
('Terminal POS Biométrico INKA-Pay Pro', 'Terminal de punto de venta con lector biométrico y conectividad Ethernet/Wi-Fi.', 249900, 25),
('Licencia Anual Suite Gestión Comercial INKA', 'Suscripción empresarial para control de inventario, facturación electrónica y reportes.', 180000, 100),
('Servidor Rack Corporativo INKA-Core R240', 'Servidor 1U Xeon E-2336, 32 GB RAM ECC, doble fuente redundante para sucursales.', 1450000, 8),
('Token Criptográfico USB FIDO2 INKA-Key', 'Llave de seguridad física para autenticación multifactor de operadores financieros.', 42900, 60),
('Servicio de Respaldo y Custodia Documental', 'Almacenamiento cifrado de contratos y expedientes comerciales (plan 2 TB).', 95000, 40),
('Kit Lector de Cédula y Firma Electrónica', 'Dispositivo de verificación de identidad presencial para ejecutivos de atención.', 78500, 30);

INSERT INTO clientes (nombre, rut, email, telefono, direccion) VALUES
('Camila Valenzuela Rojas', '16.842.319-4', 'c.valenzuela@finanzasandinas.cl', '+56 9 8412 3390', 'Av. Apoquindo 4501, Of. 1202, Las Condes'),
('Rodrigo Muñoz Sepúlveda', '14.290.875-K', 'rmunoz@comercialnorte.cl', '+56 9 7654 1120', 'Balmaceda 1840, La Serena'),
('Fernanda Tapia Contreras', '18.511.402-7', 'ftapia@inversionespacifico.cl', '+56 9 9123 4488', 'Av. Libertad 910, Viña del Mar');

INSERT INTO pedidos (cliente_id, fecha, total, estado) VALUES
(1, '2026-11-10 10:25:00', 429900, 'Completado'),
(2, '2026-11-15 16:40:00', 128700, 'En Proceso');

INSERT INTO detalle_pedido (pedido_id, producto_id, cantidad, precio) VALUES
(1, 1, 1, 249900),
(1, 2, 1, 180000),
(2, 4, 3, 42900);

CREATE USER IF NOT EXISTS 'inka_app'@'%' IDENTIFIED BY 'Inka2026!';
GRANT ALL PRIVILEGES ON *.* TO 'inka_app'@'%' WITH GRANT OPTION;
FLUSH PRIVILEGES;
