<?php

/**
 * Copyright © OXID eSales AG. All rights reserved.
 * See LICENSE file for license details.
 */

declare(strict_types=1);

namespace OxidEsales\AuthComponent\Security;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Authentication is handled by JsonLoginAuthenticator, which intercepts JSON requests to this route.
 * The controller is only reached by requests the authenticator does not support,
 * e.g. form data or a missing "Content-Type: application/json" header.
 */
final class LoginController
{
    #[Route('/api/login', methods: ['POST'])]
    public function login(): Response
    {
        return new JsonResponse(
            [
                'error' => 'Invalid login request',
                'message' => 'Send the credentials as JSON with the "Content-Type: application/json" header',
            ],
            Response::HTTP_BAD_REQUEST
        );
    }
}
