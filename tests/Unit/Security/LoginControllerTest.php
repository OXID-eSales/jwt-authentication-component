<?php

/**
 * Copyright © OXID eSales AG. All rights reserved.
 * See LICENSE file for license details.
 */

declare(strict_types=1);

namespace OxidEsales\AuthComponent\Tests\Unit\Security;

use OxidEsales\AuthComponent\Security\LoginController;
use PHPUnit\Framework\TestCase;

final class LoginControllerTest extends TestCase
{
    public function testLoginRequestNotHandledByAuthenticatorIsRejected(): void
    {
        $response = (new LoginController())->login();

        $this->assertSame(400, $response->getStatusCode());
        $this->assertSame('Invalid login request', json_decode($response->getContent(), true)['error']);
    }
}
