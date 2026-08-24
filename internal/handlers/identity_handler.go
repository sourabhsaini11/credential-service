package handlers

import (
	"errors"

	"credential-service/internal/credential"
	"credential-service/internal/service"
	"credential-service/internal/utils"

	"github.com/gofiber/fiber/v2"
)

type VerifyIdentityRequest struct {
	CredID   string `json:"cred_id" validate:"required"`
	CredType string `json:"cred_type" validate:"required"`
	Name     string `json:"name" validate:"required_if=CredType PAN"`
	Dob      string `json:"dob" validate:"required_if=CredType PAN"`
}

type IdentityHandler struct {
	service *service.IdentityService
}

func NewIdentityHandler(svc *service.IdentityService) *IdentityHandler {
	return &IdentityHandler{service: svc}
}

func (h *IdentityHandler) VerifyIdentity(c *fiber.Ctx) error {
	var req VerifyIdentityRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": "invalid JSON",
		})
	}

	if err := utils.Validate(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
			"error": err.Error(),
		})
	}

	body, err := h.service.VerifyIdentity(c.Context(), req.CredID, req.CredType, req.Name, req.Dob)
	if err != nil {
		if errors.Is(err, credential.ErrUnsupportedCredType) || errors.Is(err, credential.ErrInvalidCredID) {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{
				"error": err.Error(),
			})
		}

		return c.Status(fiber.StatusBadGateway).JSON(fiber.Map{
			"error": err.Error(),
		})
	}

	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	return c.Send(body)
}
